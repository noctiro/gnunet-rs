"""Normal C build target and staging layout, shared by build and evidence tools."""

from dataclasses import dataclass
from pathlib import PurePosixPath

from reference.layout import FS_LIBRARY, HELLO_LIBRARY, LIBEXEC, PUBLIC_CONFIG_HEADER, UTIL_LIBRARY


@dataclass(frozen=True)
class Executable:
    build_path: str
    install_dir: str


@dataclass(frozen=True)
class OptionalActors:
    executables: dict[str, Executable]
    libraries: tuple[tuple[str, str], ...] = ()
    generated_configs: tuple[str, ...] = ()
    # Meson shared_module targets are loaded at runtime, not linked by the daemon.
    plugins: tuple[str, ...] = ()
    # Libraries used by a local public-API caller without an upstream executable.
    compile_targets: tuple[str, ...] = ()


PLUGIN_DIR = "lib/gnunet"
UTIL_CONFIG = "src/lib/util/util.conf"
STATISTICS_LIBRARIES = (UTIL_LIBRARY, ("src/service/statistics", "libgnunetstatistics"))
STATISTICS_CONFIGS = (UTIL_CONFIG, "src/service/statistics/statistics.conf")
PILS_SERVICE = Executable("src/service/pils/gnunet-service-pils", LIBEXEC)
PILS_CLI = Executable("src/cli/pils/gnunet-pils", "bin")
PILS_LIBRARIES = (("src/service/pils", "libgnunetpils"), HELLO_LIBRARY)
PILS_CONFIG = "src/service/pils/pils.conf"
CADET_LIBRARY = ("src/service/cadet", "libgnunetcadet")
CORE_LIBRARY = ("src/service/core", "libgnunetcore")
DATACACHE_LIBRARY = ("src/service/datacache", "libgnunetdatacache")
DATASTORE_LIBRARY = ("src/service/datastore", "libgnunetdatastore")
DHT_LIBRARY = ("src/service/dht", "libgnunetdht")
DHT_HEAP_PLUGIN = "src/plugin/datacache/gnunet_plugin_datacache_heap"
DHT_BLOCK_PLUGIN = "src/plugin/dht/gnunet_plugin_block_dht"
DNS_LIBRARY = ("src/service/dns", "libgnunetdns")
FS_API = OptionalActors(
    executables={}, libraries=(FS_LIBRARY, DATASTORE_LIBRARY, DATACACHE_LIBRARY),
    generated_configs=(PUBLIC_CONFIG_HEADER,), compile_targets=("gnunetfs",),
)
FS_PUBLISH = Executable("src/cli/fs/gnunet-publish", "bin")
FS_PUBLISH_HELPER = Executable("src/service/fs/gnunet-helper-fs-publish", LIBEXEC)
BLOCK_LIBRARY = ("src/lib/block", "libgnunetblock")
BLOCK_GROUP_LIBRARY = ("src/lib/block", "libgnunetblockgroup")
GNSRECORD_LIBRARY = ("src/lib/gnsrecord", "libgnunetgnsrecord")
NAMECACHE_LIBRARY = ("src/service/namecache", "libgnunetnamecache")
PEERSTORE_LIBRARY = ("src/service/peerstore", "libgnunetpeerstore")
SECRETSHARING_LIBRARY = ("src/contrib/service/secretsharing", "libgnunetsecretsharing")
SQ_LIBRARY = ("src/lib/sq", "libgnunetsq")
TRANSPORT = "src/service/transport"
TRANSPORT_SERVICE = Executable(f"{TRANSPORT}/gnunet-service-transport", LIBEXEC)
TRANSPORT_CONFIG = f"{TRANSPORT}/transport.conf"
TRANSPORT_APPLICATION_LIBRARY = (TRANSPORT, "libgnunettransportapplication")
TRANSPORT_CORE_LIBRARY = (TRANSPORT, "libgnunettransportcore")
TRANSPORT_COMMUNICATOR_LIBRARY = (TRANSPORT, "libgnunettransportcommunicator")
TRANSPORT_MONITOR_LIBRARY = (TRANSPORT, "libgnunettransportmonitor")
NAT_LIBRARY = ("src/service/nat", "libgnunetnatnew")
NAT_AUTO_LIBRARY = ("src/service/nat-auto", "libgnunetnatauto")
NAT_AUTO_LIBRARIES = (NAT_LIBRARY, NAT_AUTO_LIBRARY)
NAT_AUTO_CLIENT = Executable("src/cli/nat-auto/gnunet-nat-auto", "bin")
STATISTICS_TARGETS = {
    "client": Executable("src/cli/statistics/gnunet-statistics", "bin"),
    "service": Executable("src/service/statistics/gnunet-service-statistics", LIBEXEC),
}
OPTIONAL_ACTORS = {
    "pils": OptionalActors({"service": PILS_SERVICE, "identity": PILS_CLI},
                           PILS_LIBRARIES, (PILS_CONFIG, PUBLIC_CONFIG_HEADER)),
    "arm": OptionalActors({
        "client": Executable("src/cli/arm/gnunet-arm", "bin"),
        "service": Executable("src/service/arm/gnunet-service-arm", LIBEXEC),
    }, (("src/service/arm", "libgnunetarm"),), ("src/service/arm/arm.conf",)),
    "base32": OptionalActors({"tool": Executable("src/cli/util/gnunet-base32", "bin")}),
    "ecc": OptionalActors({"tool": Executable("src/cli/util/gnunet-ecc", "bin")}),
    "core": OptionalActors({
        "service": Executable("src/service/core/gnunet-service-core", LIBEXEC),
        "pils": PILS_SERVICE,
        "identity": PILS_CLI,
    }, (
        CORE_LIBRARY, *PILS_LIBRARIES, TRANSPORT_APPLICATION_LIBRARY,
        TRANSPORT_CORE_LIBRARY,
    ), ("src/service/core/core.conf", PILS_CONFIG, PUBLIC_CONFIG_HEADER)),
    "dv": OptionalActors({
        "client": Executable("src/cli/transport/gnunet-transport", "bin"),
        "service": TRANSPORT_SERVICE,
    }, libraries=(
        TRANSPORT_COMMUNICATOR_LIBRARY, PEERSTORE_LIBRARY, *PILS_LIBRARIES, NAT_LIBRARY,
        TRANSPORT_MONITOR_LIBRARY, CORE_LIBRARY, TRANSPORT_APPLICATION_LIBRARY,
    ), generated_configs=(TRANSPORT_CONFIG, PUBLIC_CONFIG_HEADER),
        compile_targets=("gnunetcore", "gnunettransportapplication")),
    "dht": OptionalActors({
        "client": Executable("src/cli/dht/gnunet-dht-get", "bin"),
        "put": Executable("src/cli/dht/gnunet-dht-put", "bin"),
        "monitor": Executable("src/cli/dht/gnunet-dht-monitor", "bin"),
        "hello": Executable("src/cli/dht/gnunet-dht-hello", "bin"),
        "service": Executable("src/service/dht/gnunet-service-dht", LIBEXEC),
        "pils": PILS_SERVICE,
    }, (
        BLOCK_LIBRARY, BLOCK_GROUP_LIBRARY,
        CORE_LIBRARY, *PILS_LIBRARIES, TRANSPORT_APPLICATION_LIBRARY,
        DATACACHE_LIBRARY, SQ_LIBRARY, DHT_LIBRARY,
        ("src/service/nse", "libgnunetnse"), PEERSTORE_LIBRARY,
    ), ("src/service/dht/dht.conf", "src/service/dht/dhtu.conf", PILS_CONFIG,
        "src/service/datacache/datacache.conf", PUBLIC_CONFIG_HEADER), (
        DHT_HEAP_PLUGIN,
        "src/plugin/datacache/gnunet_plugin_datacache_sqlite",
        "src/plugin/block/gnunet_plugin_block_test",
        DHT_BLOCK_PLUGIN,
    )),
    "nat": OptionalActors({
        "client": Executable("src/cli/nat/gnunet-nat", "bin"),
        "service": Executable("src/service/nat/gnunet-service-nat", LIBEXEC),
    }, (NAT_LIBRARY,), ("src/service/nat/nat.conf",)),
    "nat_test": OptionalActors({
        "client": NAT_AUTO_CLIENT,
        "service": Executable("src/cli/nat-auto/gnunet-nat-server", "bin"),
    }, NAT_AUTO_LIBRARIES, ("src/service/nat-auto/nat-auto.conf",)),
    "nat_auto": OptionalActors({
        "client": NAT_AUTO_CLIENT,
        "service": Executable("src/service/nat-auto/gnunet-service-nat-auto", LIBEXEC),
    }, NAT_AUTO_LIBRARIES, ("src/service/nat-auto/nat-auto.conf", PUBLIC_CONFIG_HEADER)),
    # Both executables link only the util library, which is already staged.
    "resolver": OptionalActors({
        "client": Executable("src/cli/util/gnunet-resolver", "bin"),
        "service": Executable("src/service/util/gnunet-service-resolver", LIBEXEC),
    }, generated_configs=("src/service/util/resolver.conf",)),
    "datastore": OptionalActors({
        "client": Executable("src/cli/datastore/gnunet-datastore", "bin"),
        "service": Executable("src/service/datastore/gnunet-service-datastore", LIBEXEC),
    }, (DATASTORE_LIBRARY, DATACACHE_LIBRARY, SQ_LIBRARY),
        ("src/service/datastore/datastore.conf",),
        ("src/plugin/datastore/gnunet_plugin_datastore_sqlite",)),
    "peerstore": OptionalActors({
        "service": Executable("src/service/peerstore/gnunet-service-peerstore", LIBEXEC),
    }, (PEERSTORE_LIBRARY, HELLO_LIBRARY, SQ_LIBRARY),
        ("src/service/peerstore/peerstore.conf", PUBLIC_CONFIG_HEADER),
        ("src/plugin/peerstore/gnunet_plugin_peerstore_sqlite",)),
    "namecache": OptionalActors({
        "service": Executable("src/service/namecache/gnunet-service-namecache", LIBEXEC),
    }, (NAMECACHE_LIBRARY, GNSRECORD_LIBRARY, SQ_LIBRARY),
        ("src/service/namecache/namecache.conf", PUBLIC_CONFIG_HEADER),
        ("src/plugin/namecache/gnunet_plugin_namecache_sqlite",)),
    "namestore": OptionalActors({
        "client": Executable("src/cli/namestore/gnunet-namestore", "bin"),
        "service": Executable("src/service/namestore/gnunet-service-namestore", LIBEXEC),
        "identity-cli": Executable("src/cli/identity/gnunet-identity", "bin"),
        "identity-service": Executable("src/service/identity/gnunet-service-identity", LIBEXEC),
    }, (("src/service/namestore", "libgnunetnamestore"),
        ("src/service/identity", "libgnunetidentity"),
        NAMECACHE_LIBRARY,
        GNSRECORD_LIBRARY,
        SQ_LIBRARY),
        ("src/service/namestore/namestore.conf", "src/service/identity/identity.conf"),
        ("src/plugin/namestore/gnunet_plugin_namestore_sqlite",
         "src/plugin/gnsrecord/gnunet_plugin_gnsrecord_dns")),
    "dns_caller": OptionalActors(
        executables={}, libraries=(DNS_LIBRARY,),
        generated_configs=(PUBLIC_CONFIG_HEADER,), compile_targets=("gnunetdns",),
    ),
    "fs_metadata": FS_API,
    "fs_directory_scanner": FS_API,
    "fs_scan_benchmark": OptionalActors(
        {"helper": FS_PUBLISH_HELPER, "publish": FS_PUBLISH},
        (*FS_API.libraries, BLOCK_LIBRARY, ("src/service/identity", "libgnunetidentity")),
        FS_API.generated_configs,
    ),
    "fs_download_benchmark": OptionalActors(
        {"fs": Executable("src/service/fs/gnunet-service-fs", LIBEXEC), "pils": PILS_SERVICE,
         "publish": FS_PUBLISH, "helper": FS_PUBLISH_HELPER},
        (*FS_API.libraries, BLOCK_LIBRARY, BLOCK_GROUP_LIBRARY, *PILS_LIBRARIES,
         CORE_LIBRARY, DHT_LIBRARY, PEERSTORE_LIBRARY,
         ("src/service/identity", "libgnunetidentity"), CADET_LIBRARY),
        (*FS_API.generated_configs, "src/service/fs/fs.conf", PILS_CONFIG),
        ("src/plugin/fs/gnunet_plugin_block_fs",),
    ),
    "secretsharing_caller": OptionalActors(
        executables={}, libraries=(SECRETSHARING_LIBRARY, DATACACHE_LIBRARY),
        generated_configs=(PUBLIC_CONFIG_HEADER,), compile_targets=("gnunetsecretsharing",),
    ),
}


def cadet_actors():
    """Normal CADET and the shared services for a private local channel."""
    core, dht, peerstore = (OPTIONAL_ACTORS[name] for name in ("core", "dht", "peerstore"))
    dependencies = (core, dht, peerstore)
    return OptionalActors({
        "service": Executable("src/service/cadet/gnunet-service-cadet", LIBEXEC),
        "core": core.executables["service"],
        "dht": dht.executables["service"],
        "pils": core.executables["pils"],
        "identity": core.executables["identity"],
        "peerstore": peerstore.executables["service"],
    }, libraries=tuple(dict.fromkeys((
        CADET_LIBRARY, *(item for actors in dependencies for item in actors.libraries),
    ))), generated_configs=tuple(dict.fromkeys((
        "src/service/cadet/cadet.conf", *(item for actors in dependencies for item in actors.generated_configs),
    ))), plugins=(DHT_HEAP_PLUGIN, DHT_BLOCK_PLUGIN, *peerstore.plugins))


OPTIONAL_ACTORS["cadet"] = cadet_actors()


def gns_actors():
    # Reuse the normal backing services and their complete staged inputs. Only
    # the GNS command and resolver cross implementations in this profile.
    dependencies = {name: OPTIONAL_ACTORS[name] for name in ("arm", "dht", "namestore", "namecache")}
    dht, namestore = (dependencies[name].executables for name in ("dht", "namestore"))
    executables = {name: actors.executables["service"] for name, actors in dependencies.items()}
    executables.update({
        "client": Executable("src/cli/gns/gnunet-gns", "bin"),
        "service": Executable("src/service/gns/gnunet-service-gns", LIBEXEC),
        "pils": dht["pils"], "dht-hello": dht["hello"], "dht-monitor": dht["monitor"], "dht-get": dht["client"],
        "identity-cli": namestore["identity-cli"], "identity-service": namestore["identity-service"],
        "namestore-cli": namestore["client"],
        "revocation": Executable("src/service/revocation/gnunet-service-revocation", LIBEXEC),
        "zonemaster": Executable("src/service/zonemaster/gnunet-service-zonemaster", LIBEXEC),
    })
    return OptionalActors(executables, libraries=tuple(dict.fromkeys((
        *(item for actors in dependencies.values() for item in actors.libraries),
        DNS_LIBRARY,
        ("src/service/gns", "libgnunetgns"),
        CADET_LIBRARY,
        ("src/service/revocation", "libgnunetrevocation"),
        ("src/service/setu", "libgnunetsetu"),
    ))), generated_configs=tuple(dict.fromkeys((
        *(item for actors in dependencies.values() for item in actors.generated_configs),
        "src/service/gns/gns.conf", "src/service/revocation/revocation.conf",
        "src/service/zonemaster/zonemaster.conf",
    ))), plugins=tuple(dict.fromkeys((
        *(item for actors in dependencies.values() for item in actors.plugins),
        "src/plugin/gns/gnunet_plugin_block_gns",
        "src/plugin/gns/gnunet_plugin_gnsrecord_gns",
    ))))


OPTIONAL_ACTORS["gns"] = gns_actors()


def peer_actors(communicator: Executable):
    """One normal C node backbone and the selected peer-facing communicator."""
    components = {name: OPTIONAL_ACTORS[name] for name in ("resolver", "peerstore", "nat", "core")}
    backbone = {name: actors.executables["service"] for name, actors in components.items()}
    core = components["core"].executables
    return OptionalActors(
        backbone | {"pils": core["pils"], "pils-cli": core["identity"],
                    "transport": TRANSPORT_SERVICE,
                    "communicator": communicator,
                    "hello": Executable("src/cli/hello/gnunet-hello", "bin")},
        libraries=tuple(dict.fromkeys((
            *(library for actors in components.values() for library in actors.libraries),
            TRANSPORT_COMMUNICATOR_LIBRARY,
        ))),
        generated_configs=tuple(dict.fromkeys((
            *(config for actors in components.values() for config in actors.generated_configs),
            TRANSPORT_CONFIG,
        ))),
        plugins=components["peerstore"].plugins,
    )


for transport in ("tcp", "udp", "quic"):
    OPTIONAL_ACTORS[f"peer_{transport}"] = peer_actors(Executable(f"{TRANSPORT}/gnunet-communicator-{transport}", LIBEXEC))


DEFAULT_BUILD_TYPE = "debugoptimized"
BUILD_TYPES = (DEFAULT_BUILD_TYPE, "release")
# The pinned upstream makes its raw QUIC communicator experimental and requires libquiche.
QUIC_PROFILE = "peer_quic"


def meson_compile(meson, build, jobs, targets):
    return [str(meson), "compile", "-C", str(build), "-j", str(jobs), *targets]


def meson_setup(meson, build, source, prefix, *, published, build_type, experimental):
    if build_type not in BUILD_TYPES:
        raise ValueError(f"unsupported C reference build type: {build_type}")
    setup = [str(meson), "setup", str(build), str(source), "--prefix=" + str(prefix), "--libdir=lib",
             f"--buildtype={build_type}", "-Ddisable-autostart=true", "-Dexclude-manpages=true",
             "-Dinstall-rpath=true", "-Dtestbed=false", f"-Dexperimental={str(experimental).lower()}"]
    if published:
        setup.append("--wrap-mode=nodownload")
    return setup


def meson_targets(executables, plugins, compile_targets):
    return tuple(dict.fromkeys((*(PurePosixPath(executable.build_path).name for executable in executables),
                                *(PurePosixPath(plugin).name for plugin in plugins), *compile_targets)))


def profile_targets(profiles):
    actors = [OPTIONAL_ACTORS[name] for name in profiles]
    return meson_targets(
        (*STATISTICS_TARGETS.values(), *(program for profile in actors for program in profile.executables.values())),
        (plugin for profile in actors for plugin in profile.plugins),
        (target for profile in actors for target in profile.compile_targets),
    )


def build_commands(meson, build, source, prefix, jobs, executables, *, plugins=(), compile_targets=(), published=False,
                   build_type=DEFAULT_BUILD_TYPE, experimental=False):
    setup = meson_setup(meson, build, source, prefix, published=published, build_type=build_type, experimental=experimental)
    targets = meson_targets(executables, plugins, compile_targets)
    return (("meson-setup", setup), ("meson-build", meson_compile(meson, build, jobs, targets)))
