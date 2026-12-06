"""Check native peer identity decoding and the comparison capability gate."""

from contextlib import redirect_stderr, redirect_stdout
import ctypes
import errno
import io
import struct
import sys
from unittest import TestCase
from unittest.mock import Mock, patch

from daemon_compare import cases, unix_credentials as credentials


EXPECTED = credentials.PeerCredentials(129, 1000, 1001)


class UnixCredentials(TestCase):
    def test_linux_keeps_the_kernel_pid_uid_gid_tuple(self):
        stream = Mock()
        stream.getsockopt.return_value = struct.pack("=iII", *EXPECTED)
        with (patch.object(credentials.platform, "system", return_value="Linux"),
              patch.object(credentials.socket, "SO_PEERCRED", 17, create=True)):
            self.assertEqual(credentials.peer_credentials(stream), EXPECTED)
        stream.getsockopt.assert_called_once_with(credentials.socket.SOL_SOCKET, 17, 12)

    def test_darwin_uses_pid_and_libc_effective_identity_on_the_connected_socket(self):
        stream = Mock()
        stream.fileno.return_value = 14
        stream.getsockopt.return_value = struct.pack("=i", EXPECTED.pid)

        def getpeereid(fd, uid, gid):
            self.assertEqual(fd, 14)
            ctypes.cast(uid, ctypes.POINTER(ctypes.c_uint))[0] = EXPECTED.uid
            ctypes.cast(gid, ctypes.POINTER(ctypes.c_uint))[0] = EXPECTED.gid
            return 0

        with (patch.object(credentials.platform, "system", return_value="Darwin"),
              patch.object(credentials, "_getpeereid", return_value=getpeereid)):
            self.assertEqual(credentials.peer_credentials(stream), EXPECTED)
        stream.getsockopt.assert_called_once_with(0, 2, 4)

    def test_darwin_libc_failure_cannot_match_the_unix_listener(self):
        stream = Mock()
        stream.getsockopt.return_value = struct.pack("=i", EXPECTED.pid)

        def getpeereid(*_):
            ctypes.set_errno(errno.ENOTCONN)
            return -1

        with (patch.object(credentials.platform, "system", return_value="Darwin"),
              patch.object(credentials, "_getpeereid", return_value=getpeereid),
              self.assertRaises(OSError) as error):
            credentials.peer_credentials(stream)
        self.assertEqual(error.exception.errno, errno.ENOTCONN)

    def test_freebsd_reads_the_full_versioned_credential_including_pid(self):
        # Native LP64 and ILP32 use different alignment for the xucred union.
        layout = struct.Struct("=IIh2x16I4xi4x" if struct.calcsize("P") == 8 else "=IIh2x16Ii")
        stream = Mock()
        stream.getsockopt.return_value = layout.pack(0, EXPECTED.uid, 1, EXPECTED.gid, *([0] * 15), EXPECTED.pid)
        with patch.object(credentials.platform, "system", return_value="FreeBSD"):
            self.assertEqual(credentials.peer_credentials(stream), EXPECTED)
            for invalid in (layout.pack(1, EXPECTED.uid, 1, EXPECTED.gid, *([0] * 15), EXPECTED.pid),
                            layout.pack(0, EXPECTED.uid, 17, EXPECTED.gid, *([0] * 15), EXPECTED.pid),
                            layout.pack(0, EXPECTED.uid, 1, EXPECTED.gid, *([0] * 15), 0),
                            bytes(layout.size - 1)):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    stream.getsockopt.return_value = invalid
                    credentials.peer_credentials(stream)
        self.assertEqual(stream.getsockopt.call_args_list[0].args, (0, 1, layout.size))

    def test_native_credential_support_requires_profile_opt_in(self):
        argv = ["comparison", "--reference", "reference.json", "--rust-client", "client", "--rust-service", "service",
                "--output", "scratch"]
        with (patch.object(sys, "argv", argv), patch.object(cases.platform, "system", return_value="Darwin"),
              patch.object(cases, "execute", return_value={"status": "passed"}) as execute,
              redirect_stderr(io.StringIO()) as error, redirect_stdout(io.StringIO())):
            with self.assertRaises(SystemExit):
                cases.comparison_main("test", "pils", Mock())
            self.assertIn("requires Unix socket peer credentials on Linux", error.getvalue())
            execute.assert_not_called()
            self.assertEqual(cases.comparison_main("test", "pils", Mock(),
                                                  credential_hosts=credentials.NATIVE_UNIX_PEER_HOSTS), 0)
            execute.assert_called_once()
