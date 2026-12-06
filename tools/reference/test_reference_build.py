"""Exercise optional reference build profiles with synthetic Meson outputs."""
import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import build_reference as builder
from daemon_compare.inputs import ReferenceBuild
from reference.build_targets import OPTIONAL_ACTORS, PLUGIN_DIR, STATISTICS_CONFIGS, STATISTICS_LIBRARIES, STATISTICS_TARGETS
from reference.layout import CONFIG_HEADER
from reference.quiche_provider import Provider, SONAME


PLUGINS = {
    "dv": {},
    "ecc": {},
    "dht": {
        "gnunet_plugin_datacache_heap": "datacache",
        "gnunet_plugin_datacache_sqlite": "datacache",
        "gnunet_plugin_block_test": "block",
        "gnunet_plugin_block_dht": "dht",
    },
    "datastore": {"gnunet_plugin_datastore_sqlite": "datastore"},
    "fs_download_benchmark": {"gnunet_plugin_block_fs": "fs"},
    "peerstore": {"gnunet_plugin_peerstore_sqlite": "peerstore"},
    "namecache": {"gnunet_plugin_namecache_sqlite": "namecache"},
}
ACTORS = {
    "dv": {"gnunet-service-transport", "gnunet-transport"},
    "ecc": {"gnunet-ecc"},
    "dht": {"gnunet-service-dht", "gnunet-service-pils", "gnunet-dht-get", "gnunet-dht-put",
            "gnunet-dht-monitor", "gnunet-dht-hello"},
    "datastore": {"gnunet-datastore", "gnunet-service-datastore"},
    "fs_download_benchmark": {"gnunet-service-fs", "gnunet-service-pils",
                              "gnunet-publish", "gnunet-helper-fs-publish"},
    "peerstore": {"gnunet-service-peerstore"},
    "namecache": {"gnunet-service-namecache"},
}
COMPILE_TARGETS = {"dv": {"gnunetcore", "gnunettransportapplication"}}
PLUGINS["gns"] = PLUGINS["dht"] | PLUGINS["namecache"] | {
    "gnunet_plugin_namestore_sqlite": "namestore",
    "gnunet_plugin_gnsrecord_dns": "gnsrecord",
    "gnunet_plugin_block_gns": "gns",
    "gnunet_plugin_gnsrecord_gns": "gns",
}
PLUGINS["peer_tcp"] = PLUGINS["peerstore"]
PLUGINS["peer_quic"] = PLUGINS["peerstore"]
PLUGINS["cadet"] = {name: PLUGINS["dht"][name] for name in (
    "gnunet_plugin_datacache_heap", "gnunet_plugin_block_dht",
)} | PLUGINS["peerstore"]
CADET_ACTORS = {"service": "gnunet-service-cadet", "core": "gnunet-service-core", "dht": "gnunet-service-dht",
                "pils": "gnunet-service-pils", "identity": "gnunet-pils", "peerstore": "gnunet-service-peerstore"}
ACTORS["cadet"] = set(CADET_ACTORS.values())
ACTORS["gns"] = {"gnunet-gns", "gnunet-identity", "gnunet-namestore", "gnunet-dht-hello", "gnunet-dht-monitor"} | {
    f"gnunet-service-{service}" for service in (
        "arm", "dht", "gns", "identity", "namecache", "namestore", "pils", "revocation", "zonemaster",
    )
}
TCP_PEER_ACTORS = {
    "resolver": "gnunet-service-resolver", "peerstore": "gnunet-service-peerstore",
    "nat": "gnunet-service-nat", "core": "gnunet-service-core", "pils": "gnunet-service-pils",
    "transport": "gnunet-service-transport", "communicator": "gnunet-communicator-tcp",
    "pils-cli": "gnunet-pils", "hello": "gnunet-hello",
}
ACTORS["peer_tcp"] = set(TCP_PEER_ACTORS.values())
ACTORS["peer_quic"] = ACTORS["peer_tcp"] - {"gnunet-communicator-tcp"} | {"gnunet-communicator-quic"}


class ReferenceProfileBuildTests(unittest.TestCase):
    def make_reference(self, root, suffix, profiles, **options):
        output, prefix, source = (root / name for name in ("out", "prefix", "source"))
        build = output / "build"
        descriptors = [OPTIONAL_ACTORS[profile] for profile in profiles]
        plugins = {target: directory for profile in profiles for target, directory in PLUGINS[profile].items()}

        def write(relative, contents=None):
            path = build / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(path.name if contents is None else contents)
            return path

        def meson(_output, name, argv, _env, timeout=None):
            if name == "meson-build":
                expected = {"gnunet-statistics", "gnunet-service-statistics", *plugins}
                expected.update(*(ACTORS[name] for name in profiles))
                expected.update(*(COMPILE_TARGETS.get(name, ()) for name in profiles))
                self.assertEqual(set(argv[argv.index("-j") + 2:]), expected)
                programs = [item for profile in descriptors for item in profile.executables.values()]
                libraries = [item for profile in descriptors for item in profile.libraries]
                configs = [item for profile in descriptors for item in profile.generated_configs]
                for program in (*STATISTICS_TARGETS.values(), *programs):
                    write(program.build_path).chmod(0o700)
                for directory, stem in (*STATISTICS_LIBRARIES, *libraries):
                    write(Path(directory) / (stem + suffix))
                for plugin, directory in plugins.items():
                    write(Path("src/plugin") / directory / ("lib" + plugin + suffix))
                for config in (*STATISTICS_CONFIGS, *configs):
                    write(config)
                version = builder.TAG.removeprefix("v")
                write(CONFIG_HEADER, f'#define PACKAGE_VERSION "{version}"\n')
            if name == "quiche-link":
                log = _output / "quiche-link.log"
                log.write_text(f"\t{SONAME} => {_env['LD_LIBRARY_PATH']}/{SONAME} (0x1234)\n")
                return {"name": name, "argv": list(map(str, argv)), "exit_code": 0, "log": str(log)}
            return {"name": name, "argv": argv, "exit_code": 0}

        source.mkdir()
        upstream = {"tag": builder.TAG}
        with (patch.object(builder, "recorded_source_state", return_value=upstream),
              patch.object(builder, "run_logged", side_effect=meson), redirect_stdout(io.StringIO())):
            status = builder.build_reference(source=source, output=output, prefix=prefix, meson="meson",
                                             ninja=None, jobs=1, deps_prefix=None, profiles=profiles, **options)
        receipt = output / "build-result.json"
        self.assertEqual(status, 0, json.loads(receipt.read_bytes()).get("failure"))
        return receipt, build, prefix

    def test_release_build_type_is_applied_to_the_normal_meson_setup(self):
        with tempfile.TemporaryDirectory() as temp:
            receipt, _, _ = self.make_reference(Path(temp).resolve(), ".so", (), build_type="release")
            result = json.loads(receipt.read_bytes())
            [setup] = [row for row in result["commands"] if row["name"] == "meson-setup"]
            self.assertEqual(result["build_type"], "release")
            self.assertEqual([arg for arg in setup["argv"] if arg.startswith("--buildtype=")], ["--buildtype=release"])

    def test_release_ecc_receipt_binds_the_installed_cli(self):
        with (tempfile.TemporaryDirectory() as temp,
              patch("daemon_compare.inputs.recorded_source_state", return_value={"tag": builder.TAG})):
            receipt, _, prefix = self.make_reference(Path(temp).resolve(), ".so", ("ecc",), build_type="release")
            reference = ReferenceBuild.load(receipt, "ecc")
            self.assertEqual(reference.executables, {"tool": prefix / "bin" / "gnunet-ecc"})

    def test_build_stages_and_binds_only_the_requested_runtime_plugins(self):
        for suffix in (".so", ".dylib"):
            with (self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as temp,
                  patch("daemon_compare.inputs.recorded_source_state", return_value={"tag": builder.TAG})):
                receipt, build, prefix = self.make_reference(Path(temp).resolve(), suffix, ("dht",))
                def load():
                    return ReferenceBuild.load(receipt, "dht", expected_origin="pinned")
                reference = load()
                self.assertEqual(reference.executables.keys(), {"client", "put", "monitor", "hello", "service", "pils"})
                directory = prefix / "lib/gnunet"
                self.assertEqual(reference.environment["LTDL_LIBRARY_PATH"], str(directory))
                for plugin, origin in PLUGINS["dht"].items():
                    filename = f"lib{plugin}{suffix}"
                    self.assertIn(directory / filename, reference.digests)
                    self.assertIn(build / "src/plugin" / origin / filename, reference.digests)
                self.assertTrue(reference.artifacts_unchanged())
                rogue = directory / f"libgnunet_plugin_block_other{suffix}"
                rogue.write_bytes(b"unrecorded module")
                self.assertFalse(reference.artifacts_unchanged())
                with self.assertRaisesRegex(ValueError, "installed reference plugins"):
                    load()
                rogue.unlink()
                original = build / "src/plugin/block" / ("libgnunet_plugin_block_test" + suffix)
                staged = directory / original.name
                for path in (original, staged):
                    contents = path.read_bytes()
                    path.write_bytes(b"substituted")
                    with self.assertRaisesRegex(ValueError, "input changed"):
                        load()
                    path.write_bytes(contents)
                rows = json.loads(receipt.read_bytes())
                rows["dht"]["plugins"].pop()
                receipt.write_text(json.dumps(rows))
                with self.assertRaisesRegex(ValueError, "do not match the build profile"):
                    load()

    def test_database_actors_bind_sqlite_in_separate_and_shared_prefixes(self):
        for profiles in (("datastore",), ("peerstore",), ("namecache",),
                         ("dht", "datastore", "peerstore", "namecache")):
            with (self.subTest(profiles=profiles), tempfile.TemporaryDirectory() as temp,
                  patch("daemon_compare.inputs.recorded_source_state", return_value={"tag": builder.TAG})):
                receipt, build, prefix = self.make_reference(Path(temp).resolve(), ".so", profiles)
                directory = prefix / PLUGIN_DIR
                expected = {directory / f"lib{name}.so" for profile in profiles for name in PLUGINS[profile]}
                for profile in profiles:
                    reference = ReferenceBuild.load(receipt, profile, expected_origin="pinned")
                    self.assertEqual(set(reference.plugins), expected)
                    self.assertTrue(reference.artifacts_unchanged())
                    if profile == "dht":
                        continue
                    self.assertEqual({path.name for path in reference.executables.values()}, ACTORS[profile])
                    self.assertEqual(reference.environment["LTDL_LIBRARY_PATH"], str(directory))
                    self.assertIn(build / "src/lib/sq/libgnunetsq.so", reference.digests)
                    self.assertIn(prefix / "lib/libgnunetsq.so", reference.digests)
                    self.assertIn(build / f"src/plugin/{profile}/libgnunet_plugin_{profile}_sqlite.so",
                                  reference.digests)

    def test_private_gns_includes_the_publication_actors_and_binds_their_plugins(self):
        with (tempfile.TemporaryDirectory() as temp,
              patch("daemon_compare.inputs.recorded_source_state", return_value={"tag": builder.TAG})):
            receipt, build, prefix = self.make_reference(Path(temp).resolve(), ".so", ("dht", "namecache", "gns"))
            reference = ReferenceBuild.load(receipt, "gns", expected_origin="pinned")
            self.assertEqual({path.name for path in reference.executables.values()}, ACTORS["gns"])
            self.assertEqual(set(reference.plugins), {prefix / PLUGIN_DIR / f"lib{name}.so"
                                                      for name in PLUGINS["gns"]})
            (build / "src/plugin/gns/libgnunet_plugin_block_gns.so").write_bytes(b"substituted")
            with self.assertRaisesRegex(ValueError, "input changed"):
                ReferenceBuild.load(receipt, "gns", expected_origin="pinned")

    def test_cadet_binds_the_local_backbone_without_a_transport_daemon(self):
        for suffix in (".so", ".dylib"):
            with (self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as temp,
                  patch("daemon_compare.inputs.recorded_source_state", return_value={"tag": builder.TAG})):
                receipt, build, prefix = self.make_reference(Path(temp).resolve(), suffix, ("cadet", "peerstore"))
                reference = ReferenceBuild.load(receipt, "cadet", expected_origin="pinned")
                self.assertEqual({name: path.name for name, path in reference.executables.items()}, CADET_ACTORS)
                self.assertEqual(reference.statistics["service"].name, "gnunet-service-statistics")
                self.assertEqual({path.name for path in reference.plugins},
                                 {f"lib{name}{suffix}" for name in PLUGINS["cadet"]})
                for library in ("cadet", "core", "dht", "peerstore", "transportcore", "transportapplication"):
                    self.assertIn(prefix / "lib" / f"libgnunet{library}{suffix}", reference.digests)
                self.assertIn(build / "src/service/cadet/cadet.conf", reference.digests)
                self.assertTrue(reference.artifacts_unchanged())

    def test_fs_download_stages_the_publisher_helper_and_block_plugin(self):
        with (tempfile.TemporaryDirectory() as temp,
              patch("daemon_compare.inputs.recorded_source_state", return_value={"tag": builder.TAG})):
            profiles = ("datastore", "fs_download_benchmark")
            receipt, _, prefix = self.make_reference(Path(temp).resolve(), ".so", profiles)
            reference = ReferenceBuild.load(receipt, "fs_download_benchmark", expected_origin="pinned")
            self.assertEqual({path.name for path in reference.executables.values()}, ACTORS["fs_download_benchmark"])
            self.assertEqual({path.name for path in reference.plugins},
                             {"libgnunet_plugin_block_fs.so", "libgnunet_plugin_datastore_sqlite.so"})
            self.assertIn(prefix / "lib/libgnunetblockgroup.so", reference.digests)
            self.assertTrue(reference.artifacts_unchanged())

    def test_peer_tcp_binds_the_normal_communicator_and_its_backbone(self):
        with (tempfile.TemporaryDirectory() as temp,
              patch("daemon_compare.inputs.recorded_source_state", return_value={"tag": builder.TAG})):
            receipt, build, prefix = self.make_reference(Path(temp).resolve(), ".so", ("peer_tcp", "peerstore"))

            def load():
                return ReferenceBuild.load(receipt, "peer_tcp", expected_origin="pinned")

            reference = load()
            self.assertEqual({name: path.name for name, path in reference.executables.items()}, TCP_PEER_ACTORS)
            self.assertEqual(reference.statistics["service"].name, "gnunet-service-statistics")
            self.assertEqual(reference.plugins, (prefix / PLUGIN_DIR / "libgnunet_plugin_peerstore_sqlite.so",))
            transport = build / "src/service/transport"
            for name in ("application", "communicator", "core"):
                filename = f"libgnunettransport{name}.so"
                self.assertIn(transport / filename, reference.digests)
                self.assertIn(prefix / "lib" / filename, reference.digests)
            self.assertIn(transport / "transport.conf", reference.digests)
            reference.executables["communicator"].write_bytes(b"different communicator")
            with self.assertRaisesRegex(ValueError, "input changed"):
                load()

    def test_quic_receipt_binds_the_staged_library_and_enables_the_upstream_target(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            provider_prefix = root / "provider/prefix"
            library = provider_prefix / "lib" / SONAME
            library.parent.mkdir(parents=True)
            library.write_bytes(b"libquiche provider")
            digest = builder.sha256(library)
            provider = Provider(provider_prefix, library, ({"path": str(library), "sha256": digest},), digest)
            provider_receipt = root / "provider/quiche-result.json"
            provider_receipt.touch()
            with (patch("reference.quiche_provider.load_provider", return_value=provider),
                  patch("daemon_compare.inputs.recorded_source_state", return_value={"tag": builder.TAG})):
                receipt, _, prefix = self.make_reference(root, ".so", ("peer_quic",), quiche_provider=provider_receipt)
                reference = ReferenceBuild.load(receipt, "peer_quic")
                staged = prefix / "lib" / SONAME
                setup = reference.receipt["commands"][0]
                self.assertIn("-Dexperimental=true", setup["argv"])
                self.assertEqual(reference.digests[staged], digest)
                self.assertEqual(reference.digests[library], digest)
                staged.write_bytes(b"another provider")
                with self.assertRaisesRegex(ValueError, "input changed"):
                    ReferenceBuild.load(receipt, "peer_quic")

    def test_dv_binds_the_official_service_monitor_and_public_api_libraries(self):
        libraries = {
            "src/service/transport/libgnunettransportcommunicator",
            "src/service/transport/libgnunettransportmonitor",
            "src/service/transport/libgnunettransportapplication",
            "src/service/core/libgnunetcore",
            "src/service/pils/libgnunetpils",
            "src/service/peerstore/libgnunetpeerstore",
            "src/service/nat/libgnunetnatnew",
            "src/lib/hello/libgnunethello",
        }
        for suffix in (".so", ".dylib"):
            with (self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as temp,
                  patch("daemon_compare.inputs.recorded_source_state", return_value={"tag": builder.TAG})):
                receipt, build, prefix = self.make_reference(Path(temp).resolve(), suffix, ("dv",))
                reference = ReferenceBuild.load(receipt, "dv", expected_origin="pinned")
                self.assertEqual(reference.executables, {
                    "client": prefix / "bin/gnunet-transport",
                    "service": prefix / "lib/gnunet/libexec/gnunet-service-transport",
                })
                self.assertEqual(reference.plugins, ())
                self.assertEqual(
                    {Path(row["path"]) for row in reference.receipt["dv"]["libraries"]},
                    {prefix / "lib" / (Path(library).name + suffix) for library in libraries},
                )
                self.assertTrue({build / (library + suffix) for library in libraries} <= reference.digests.keys())
                self.assertTrue({
                    build / "src/service/transport/transport.conf",
                    build / "src/include/gnunet_config.h",
                    prefix / "lib" / f"libgnunetstatistics{suffix}",
                    prefix / "lib" / f"libgnunetutil{suffix}",
                } <= reference.digests.keys())
                self.assertTrue(reference.artifacts_unchanged())
                (prefix / "lib" / f"libgnunetcore{suffix}").write_bytes(b"different CORE public API")
                with self.assertRaisesRegex(ValueError, "input changed"):
                    ReferenceBuild.load(receipt, "dv", expected_origin="pinned")


if __name__ == "__main__":
    unittest.main()
