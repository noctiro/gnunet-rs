"""Observe a connection between two owned Linux children without relaying it."""

from contextlib import contextmanager
import ctypes
import errno
from ipaddress import ip_address
import os
import re
import signal
import socket
import time

from .unix_credentials import linux_peer_credentials as peer_credentials


SOCKET_LINK = re.compile(r"socket:\[([0-9]+)\]")
PROC_ENDPOINT = re.compile(r"([0-9a-fA-F]{8}|[0-9a-fA-F]{32}):([0-9a-fA-F]{4})")
MAX_FDS = 256
POLL_INTERVAL = .01
STOP_TIMEOUT = 2


def socket_duplication():
    """Resolve the libc wrapper without depending on architecture syscall numbers."""
    if not (hasattr(os, "pidfd_open") and hasattr(os, "P_PIDFD")
            and hasattr(signal, "pidfd_send_signal") and hasattr(socket, "SO_PEERCRED")):
        raise ValueError("socket observation requires Linux pidfds and Unix peer credentials")
    try:
        getfd = ctypes.CDLL(None, use_errno=True).pidfd_getfd
    except AttributeError as error:
        raise ValueError("socket observation requires libc pidfd_getfd") from error
    getfd.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_uint)
    getfd.restype = ctypes.c_int

    def duplicate(pidfd, number):
        descriptor = getfd(pidfd, number, 0)
        if descriptor < 0:
            code = ctypes.get_errno()
            if code in (errno.EACCES, errno.EPERM):
                raise PermissionError(code, "pidfd_getfd denied for the owned client")
            raise OSError(code, "pidfd_getfd failed: " + os.strerror(code))
        return descriptor

    return duplicate


@contextmanager
def owned_pidfd(child):
    # The harness alone reaps this Popen child. A live or unreaped child
    # retains its PID until pidfd_open pins that same process.
    if child.poll() is not None:
        raise ValueError("owned child exited before socket observation")
    fd = os.pidfd_open(child.pid)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def hold_listener(child):
    """Keep the real client awaiting a reply until its socket is observed."""
    with owned_pidfd(child) as fd:
        stopped = True

        def resume():
            nonlocal stopped
            if stopped:
                try:
                    signal.pidfd_send_signal(fd, signal.SIGCONT)
                except ProcessLookupError:
                    pass  # An exited original child cannot remain stopped.
                stopped = False

        try:
            try:
                signal.pidfd_send_signal(fd, signal.SIGSTOP)
            except OSError:
                stopped = False
                raise
            deadline = time.monotonic() + STOP_TIMEOUT
            while time.monotonic() < deadline:
                status = os.waitid(os.P_PIDFD, fd, os.WSTOPPED | os.WNOHANG)
                if status is not None:
                    if (status.si_pid, status.si_code, status.si_status) != (
                            child.pid, os.CLD_STOPPED, signal.SIGSTOP):
                        raise ValueError("unexpected owned listener stop status")
                    yield resume
                    return
                if child.poll() is not None:
                    raise ValueError("owned listener exited instead of stopping")
                time.sleep(POLL_INTERVAL)
            raise TimeoutError("owned listener stop deadline elapsed")
        finally:
            resume()


def socket_fds(directory):
    with os.scandir(directory) as entries:
        for count, entry in enumerate(entries):
            if count >= MAX_FDS:
                raise ValueError("owned client descriptor count exceeded")
            try:
                link = os.readlink(entry.name, dir_fd=directory)
            except FileNotFoundError:
                continue  # The client may close auxiliary descriptors at startup.
            match = SOCKET_LINK.fullmatch(link)
            if match:
                yield int(entry.name), int(match[1])


def decode_proc_endpoint(value, byteorder):
    # Linux presents IP addresses as native-endian 32-bit words.
    match = PROC_ENDPOINT.fullmatch(value)
    if match is None:
        raise ValueError("invalid Linux socket endpoint")
    raw, port = match.groups()
    address = ip_address(b"".join(int(raw[i:i + 8], 16).to_bytes(4, byteorder)
                                 for i in range(0, len(raw), 8)))
    return address.compressed, int(port, 16)


def owned_socket_fds(child):
    """Observe the original child's socket descriptors while it stays live."""
    # Hold the descriptor directory during the bounded enumeration. The
    # harness owns this waitable child and no other caller reaps its PID.
    if child.poll() is not None:
        raise ValueError("socket owner exited before observation")
    directory = os.open(f"/proc/{child.pid}/fd", os.O_RDONLY | os.O_DIRECTORY)
    try:
        sockets = sorted(socket_fds(directory))
    finally:
        os.close(directory)
    if child.poll() is not None:
        raise ValueError("socket owner exited during observation")
    return sockets


def inspect(pidfd, descriptor, inode, path, service_pid, duplicate):
    try:
        copied = duplicate(pidfd, descriptor)
    except OSError as error:
        if error.errno == errno.EBADF:
            return None
        raise
    try:
        if os.fstat(copied).st_ino != inode:
            return None  # The original descriptor changed after enumeration.
        with socket.socket(fileno=copied) as stream:
            copied = None
            if stream.family != socket.AF_UNIX or stream.type != socket.SOCK_STREAM:
                return None
            try:
                endpoint = stream.getpeername()
            except OSError as error:
                if error.errno == errno.ENOTCONN:
                    return None
                raise
            if endpoint != os.fspath(path):
                return None
            pid, uid, gid = peer_credentials(stream)
            if pid != service_pid or uid != os.geteuid():
                raise ValueError("original client socket is not connected to the owned listener")
            return {"fd": descriptor, "inode": inode, "path": endpoint, "peer": {"pid": pid, "uid": uid, "gid": gid}}
    finally:
        if copied is not None:
            os.close(copied)


def observe_connection(child, deadline, path, service_pid, duplicate, capture_images):
    """Match the same kernel socket and capture the live process on both sides."""
    with owned_pidfd(child) as pidfd:
        directory = os.open(f"/proc/{child.pid}/fd", os.O_RDONLY | os.O_DIRECTORY)
        try:
            while time.monotonic() < deadline:
                if child.poll() is not None:
                    raise ValueError("owned client exited before connecting to the owned listener")
                matches = [row for fd, inode in socket_fds(directory)
                           if (row := inspect(pidfd, fd, inode, path, service_pid, duplicate)) is not None]
                if len(matches) > 1:
                    raise ValueError("multiple original client connections to the owned listener")
                if matches:
                    row, = matches

                    def checked_socket():
                        if time.monotonic() >= deadline:
                            raise TimeoutError("owned client image capture exceeded the connection deadline")
                        current = inspect(pidfd, row["fd"], row["inode"], path, service_pid, duplicate)
                        if current != row or child.poll() is not None:
                            raise ValueError("original client connection changed during image capture")
                        return current

                    before = capture_images()
                    connection = checked_socket()
                    after = capture_images()
                    checked_socket()
                    return {"client_pid": child.pid, "socket": connection, "images_before": before, "images_after": after}
                time.sleep(POLL_INTERVAL)
        finally:
            os.close(directory)
    raise TimeoutError("owned client connection observation deadline elapsed")
