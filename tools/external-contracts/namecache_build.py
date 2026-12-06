"""NAMECACHE's C block fixture, public clients and native SQLite services."""

from reference.daemon_compare.namecache_contract import DIRECTIONS, RUST_TARGETS
from reference.layout import UTIL_LIBRARY
from sqlite_service_build import BASE_LIBRARIES, PROBE_BUILD, SQ_LIBRARY, SqliteServiceBuild


NAMECACHE_LIBRARY = ("src/service/namecache", "libgnunetnamecache")
GNSRECORD_LIBRARY = ("src/lib/gnsrecord", "libgnunetgnsrecord")
_build = SqliteServiceBuild(
    service="namecache",
    libraries=(NAMECACHE_LIBRARY, GNSRECORD_LIBRARY, SQ_LIBRARY),
    # libgnunetnamecache supplies the client API; the daemon can omit it at link time.
    runtime_libraries=tuple(stem for _, stem in (*BASE_LIBRARIES, GNSRECORD_LIBRARY, SQ_LIBRARY)),
    probe_libraries=(NAMECACHE_LIBRARY[1], GNSRECORD_LIBRARY[1], UTIL_LIBRARY[1]),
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
    # Both comparisons generate their blocks with the C probe. When Rust serves,
    # its client also distinguishes a wire miss from a rejected C result.
    other = "rust_client" if client == "c_client" else "c_client"
    native = service if client == "c_client" else client
    actors = (client, service, other)
    return _build.build_requirements(artifacts, receipt, report, reference, rust, actors, native, mapped, aliases)
