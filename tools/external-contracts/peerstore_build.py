"""PEERSTORE's C API probe and native SQLite build actors."""

from reference.daemon_compare.peerstore_contract import DIRECTIONS, RUST_TARGETS
from reference.layout import UTIL_LIBRARY
from sqlite_service_build import PROBE_BUILD, SQ_LIBRARY, SqliteServiceBuild


PEERSTORE_LIBRARY = ("src/service/peerstore", "libgnunetpeerstore")
HELLO_LIBRARY = ("src/lib/hello", "libgnunethello")
_build = SqliteServiceBuild(
    service="peerstore",
    libraries=(PEERSTORE_LIBRARY, HELLO_LIBRARY, SQ_LIBRARY),
    runtime_libraries=(UTIL_LIBRARY[1], PEERSTORE_LIBRARY[1], HELLO_LIBRARY[1], SQ_LIBRARY[1]),
    probe_libraries=(PEERSTORE_LIBRARY[1], UTIL_LIBRARY[1]),
    rust_targets=RUST_TARGETS,
)
PROFILE = _build.profile
PROBE = _build.probe
SQLITE_PLUGIN = _build.plugin
library_files = _build.library_files
check_libraries = _build.check_libraries
check_cargo = _build.check_cargo
validate_build = _build.validate_build


def build_requirements(artifacts, receipt, report, reference, rust, direction, mapped, aliases):
    client, service = DIRECTIONS[direction]
    native = service if client == "c_client" else client
    return _build.build_requirements(artifacts, receipt, report, reference, rust, (client, service), native, mapped, aliases)
