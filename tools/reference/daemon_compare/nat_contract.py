"""Manual NAT registration across two private Unix service epochs."""

from dataclasses import dataclass

PROFILE = "nat"
IPV6_PROFILE = "nat_ipv6"
RUN_KIND = "official-c-nat-registration"
RUNTIME_PREFIX = "gn-nat-"
CONFIG = "nat.conf"
SOCKET = "nat.sock"
IDLE = "no-registration"
MONITOR = "nat-client"
SERVICES = ("nat-service", "nat-service-restarted")
COMMANDS = (IDLE, SERVICES[0], MONITOR, SERVICES[1])
CHECKPOINTS = ("ready_images", "pre_stop_images")
DIRECTIONS = {"C-to-Rust": ("c_client", "rust_service"), "Rust-to-C": ("rust_client", "c_service")}
RUST_TARGETS = {role: ("bin", program, f"apps/{program}/Cargo.toml") for role, program in (
    ("rust_client", "gnunet-nat"), ("rust_service", "gnunet-service-nat"),
)}

SECTION = "nat-interop"
# Official GNUNET_NAT_AC_GLOBAL | GNUNET_NAT_AC_MANUAL.
MANUAL_GLOBAL = 4 | 256

FIRST, RESTARTED = SERVICES
ADDED, WITHDRAWN, READVERTISED = ("manual-address-added", "manual-address-withdrawn", "manual-address-readvertised")
CHECK_SEQUENCE = (
    "starts-without-service-socket", IDLE + "-exit", "no-registration-exits-without-service",
    FIRST + "-owns-listener", FIRST + "-listening", ADDED,
    FIRST + "-graceful-exit", FIRST + "-stopped-on-request", FIRST + "-socket-removed", WITHDRAWN,
    RESTARTED + "-owns-listener", RESTARTED + "-listening", READVERTISED,
    MONITOR + "-graceful-exit", MONITOR + "-stopped-on-request", "exact-callback-stdout",
    RESTARTED + "-graceful-exit", RESTARTED + "-stopped-on-request", RESTARTED + "-socket-removed",
    "configuration-unchanged", "owned-runtime-removed",
)
CHECKS = set(CHECK_SEQUENCE)


@dataclass(frozen=True)
class RegistrationFixture:
    local: str
    candidate: str
    disable_ipv6_listener: bool
    directory_prefix: str

    def configuration(self, runtime):
        if any(char in str(runtime) for char in "\r\n"):
            raise ValueError("NAT configuration paths must fit on one line")
        listener_option = "DISABLEV6 = YES\n" if self.disable_ipv6_listener else ""
        return f"""[PATHS]
GNUNET_HOME = {runtime}
GNUNET_RUNTIME_DIR = {runtime}
[nat]
UNIXPATH = {runtime / SOCKET}
PORT = 0
HOSTNAME = localhost
UNIX_MATCH_UID = YES
UNIX_MATCH_GID = NO
ENABLE_IPSCAN = NO
ENABLE_UPNP = NO
USE_STUN = NO
{listener_option}[{SECTION}]
HOLE_EXTERNAL = {self.candidate}
"""

    def options(self, name, config):
        base = ["-c", str(config), "-L", "ERROR"]
        if name == IDLE:
            return [*base, "--tcp", "unused"]
        if name == MONITOR:
            return [*base, "--section", SECTION, "--in", self.local, "--udp"]
        return base

    def callbacks(self):
        address = f"{self.candidate} ({MANUAL_GLOBAL})"
        return {ADDED: f"+ {address}", WITHDRAWN: f"- {address}", READVERTISED: f"+ {address}"}

    def transcript(self):
        return ("\n".join(self.callbacks().values()) + "\n").encode("ascii")

    def transcript_limit(self):
        # A PTY can turn each LF into CRLF.
        transcript = self.transcript()
        return len(transcript) + transcript.count(b"\n")


FIXTURES = {
    PROFILE: RegistrationFixture("127.0.0.1:2086", "127.0.0.1:31086", False, ""),
    # DISABLEV6 controls the service's TCP listener; it does not filter addresses registered over IPC.
    IPV6_PROFILE: RegistrationFixture("[::1]:2086", "[::1]:31086", True, "nat-ipv6-"),
}


def case_directory(direction, *, profile=PROFILE):
    return FIXTURES[profile].directory_prefix + direction


def profile_fields(profile):
    # Existing IPv4 receipts identify the default comparison implicitly.
    return {} if profile == PROFILE else {"comparison_profile": profile}
