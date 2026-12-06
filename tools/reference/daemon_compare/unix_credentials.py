"""Read the connected Unix stream peer's kernel PID, UID and GID."""

import ctypes
from functools import cache
import os
import platform
import socket
import struct
from typing import NamedTuple


LINUX_UCRED = struct.Struct("=iII")
PID = struct.Struct("=i")
# Darwin and FreeBSD sys/un.h. CPython does not export every option.
SOL_LOCAL = 0
LOCAL_PEERCRED = 0x001
LOCAL_PEERPID = 0x002


class PeerCredentials(NamedTuple):
    pid: int
    uid: int
    gid: int


class _FreeBsdPid(ctypes.Union):
    # FreeBSD sys/ucred.h retains the pointer-sized slot for ABI compatibility.
    _fields_ = [("_reserved", ctypes.c_void_p), ("pid", ctypes.c_int)]


class _FreeBsdXucred(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint), ("uid", ctypes.c_uint), ("group_count", ctypes.c_short),
                ("groups", ctypes.c_uint * 16), ("identity", _FreeBsdPid)]


def _getsockopt(stream, level, option, size):
    raw = stream.getsockopt(level, option, size)
    if len(raw) != size:
        raise ValueError("unexpected Unix peer credential layout")
    return raw


def linux_peer_credentials(stream):
    return PeerCredentials(*LINUX_UCRED.unpack(_getsockopt(
        stream, socket.SOL_SOCKET, socket.SO_PEERCRED, LINUX_UCRED.size)))


@cache
def _getpeereid():
    getpeereid = ctypes.CDLL(None, use_errno=True).getpeereid
    getpeereid.argtypes = (ctypes.c_int, ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint))
    getpeereid.restype = ctypes.c_int
    return getpeereid


def _darwin_peer_credentials(stream):
    (pid,) = PID.unpack(_getsockopt(stream, SOL_LOCAL, LOCAL_PEERPID, PID.size))
    uid, gid = ctypes.c_uint(), ctypes.c_uint()
    if _getpeereid()(stream.fileno(), ctypes.byref(uid), ctypes.byref(gid)) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return PeerCredentials(pid, uid.value, gid.value)


def _freebsd_peer_credentials(stream):
    raw = _getsockopt(stream, SOL_LOCAL, LOCAL_PEERCRED, ctypes.sizeof(_FreeBsdXucred))
    value = _FreeBsdXucred.from_buffer_copy(raw)
    # XUCRED_VERSION and XU_NGROUPS are defined by FreeBSD sys/ucred.h.
    if value.version != 0 or not 1 <= value.group_count <= len(value.groups):
        raise ValueError("invalid FreeBSD Unix peer credential version or group count")
    return PeerCredentials(value.identity.pid, value.uid, value.groups[0])


_READERS = {"Linux": linux_peer_credentials, "Darwin": _darwin_peer_credentials,
            "FreeBSD": _freebsd_peer_credentials}
NATIVE_UNIX_PEER_HOSTS = tuple(_READERS)


def supported(host):
    return (hasattr(socket, "AF_UNIX") and host in _READERS
            and (host != "Linux" or hasattr(socket, "SO_PEERCRED")))


def peer_credentials(stream):
    host = platform.system()
    if not supported(host):
        raise ValueError(f"Unix socket peer credentials are unavailable on {host}")
    value = _READERS[host](stream)
    if value.pid <= 0:
        raise ValueError("Unix socket did not return a live peer PID")
    return value
