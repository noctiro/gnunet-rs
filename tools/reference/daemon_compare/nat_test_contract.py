"""Observations shared by the direct NAT-TEST runner and its CI consumer."""

import signal

PROFILE = "nat_test"
RUN_KIND = "official-c-nat-test-direct"
SECTION = "nat-test-interop"
LOOPBACK = "127.0.0.1"
CLIENT = "nat-test-client"
REGISTRATION = "nat-registration"
SERVER = "nat-test-server"
SUCCESS_LINE = "NAT test result: Operation Successful"
MAX_TRANSCRIPT_BYTES = 4096
RUNTIME_PREFIX = "gn-nt-"
CONFIG = "nat-test.conf"
RUST_TARGETS = {
    "rust_client": ("bin", "gnunet-nat-auto", "apps/gnunet-nat-auto/Cargo.toml"),
    "rust_service": ("bin", "gnunet-nat-server", "apps/gnunet-nat-server/Cargo.toml"),
    "rust_nat": ("bin", "gnunet-service-nat", "apps/gnunet-service-nat/Cargo.toml"),
}
NAT_CASES = {f"{direction}-{protocol}": (direction, protocol)
             for protocol in ("udp", "tcp") for direction in ("C-to-Rust", "Rust-to-C")}
NAT_EXIT_BLOCKER = "nat-test-c-client-exit"
REQUIRED_CHECKS = {"challenge-received", "test-socket-removed", "nat-socket-removed",
                   "configuration-unchanged", "owned-runtime-removed"} | {
    f"{actor}-{check}" for actor in (REGISTRATION, SERVER)
    for check in ("owns-listener", "listening", "stopped-on-request", "graceful-exit")
}

# These source identities do not follow changes to the baseline pin.
KNOWN_EXIT_BLOCKER_SOURCES = {
    "unmodified-official-c-reference-build": ("revision", "346358e26d4dcc2dc4f51bef5d52dca29c7d8165"),
    "unmodified-signed-gnu-c-reference-build": (  # 0.29.0
        "archive_sha256", "c27055165d347388dd487a07d7d131506cae2eeca5ee2d49cfcccada1ac29acc"),
}


def configuration(runtime, port):
    text = f"""[PATHS]
GNUNET_HOME = {runtime}
GNUNET_RUNTIME_DIR = {runtime}
SUID_BINARY_PATH = {runtime / 'empty-bin'}
[{SECTION}]
PORT = {port}
HOLE_EXTERNAL = {LOOPBACK}:{port}
[nat-rust]
TEST_TIMEOUT = 10 s
"""
    for section, endpoint in (("nat", "nat.sock"),
                              ("nat-server", "test.sock"),
                              ("gnunet-nat-server", "test.sock")):
        text += f"""[{section}]
UNIXPATH = {runtime / endpoint}
PORT = 0
HOSTNAME = {LOOPBACK}
BINDTO = {LOOPBACK}
UNIX_MATCH_UID = YES
UNIX_MATCH_GID = NO
"""
        if section == "nat":
            text += """ENABLE_IPSCAN = NO
ENABLE_UPNP = NO
RETURN_LOCAL_ADDRESSES = YES
USE_STUN = NO
"""
    return text.encode("utf-8")


def affected_c_source(build_kind, upstream):
    source = KNOWN_EXIT_BLOCKER_SOURCES.get(build_kind)
    return source is not None and isinstance(upstream, dict) and upstream.get(source[0]) == source[1]


def reaped_after_timeout(command):
    """The owned client missed its deadline, then retired during cleanup."""
    code = command.get("exit_code")
    forced = command.get("forced_cleanup", False)
    return (command.get("timed_out") is True and type(code) is int and type(forced) is bool
            and "forced_kill" not in command and "stop_signal" not in command
            and (code in (0, -signal.SIGTERM) or (forced and code == -signal.SIGKILL)))


def challenge_received(stdout):
    """The C-locale result has one complete line, also accepting PTY line endings."""
    expected = SUCCESS_LINE.encode("ascii")
    return stdout in (expected + b"\n", expected + b"\r\n")
