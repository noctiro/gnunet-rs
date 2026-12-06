"""Check NAMECACHE's distinct live library and public probe requirements."""

from pathlib import Path, PurePosixPath
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import namecache_build as build
from sqlite_service_build import SqliteServiceBuild


def artifact(path, digit):
    return {"path": path, "sha256": digit * 64}


class NamecacheBuild(unittest.TestCase):
    def setUp(self):
        libraries = ("util", "statistics", "namecache", "gnsrecord", "sq")
        self.staged = {
            name: dict(artifact(f"/stage/lib/libgnunet{name}.so.0.0.0", digit), symlink=False)
            for name, digit in zip(libraries, "01234", strict=True)
        }
        self.plugin = dict(artifact(f"/stage/lib/gnunet/{build.SQLITE_PLUGIN}", "5"), symlink=False)
        self.link = dict(artifact("/stage/lib/libgnunetnamecache.so", "2"), symlink=True)
        self.reference = {
            "build": "/reference/build", "prefix": "/stage",
            "libraries": [self.staged[name] for name in ("util", "statistics")],
            "namecache": {"libraries": [self.staged[name] for name in ("namecache", "gnsrecord", "sq")] + [self.link],
                          "plugins": [self.plugin]},
        }

    def test_daemon_needs_sqlite_plugin_and_implementation_libraries(self):
        real, links = build.library_files(self.reference)
        self.assertNotIn(self.link["path"], real)
        self.assertEqual(links[self.link["path"]], real[self.staged["namecache"]["path"]])
        rows = [self.staged[name] for name in ("util", "statistics", "gnsrecord", "sq")] + [self.plugin]
        mappings = [{"mapped_path": row["path"], "artifact": {"sha256": row["sha256"]}} for row in rows]
        self.assertEqual(set(build.check_libraries(mappings, real, "c_service")), {row["path"] for row in rows})
        with self.assertRaisesRegex(ValueError, "did not map"):
            build.check_libraries(mappings[:-1], real, "c_service")
        with self.assertRaisesRegex(ValueError, "unbound official C library"):
            build.check_libraries(mappings, real, "rust_service")
        mappings[-1]["artifact"]["sha256"] = "6" * 64
        with self.assertRaisesRegex(ValueError, "unbound official C library"):
            build.check_libraries(mappings, real, "c_service")

    def test_probe_link_name_cannot_substitute_another_library_digest(self):
        self.link["sha256"] = self.staged["gnsrecord"]["sha256"]
        with self.assertRaisesRegex(ValueError, "library link is missing its built file"):
            build.library_files(self.reference)

    def test_both_directions_bind_probe_and_only_live_service_build(self):
        _, aliases = build.library_files(self.reference)
        native_c = artifact("/reference/build/src/service/namecache/gnunet-service-namecache", "6")
        probe_lib = aliases[self.link["path"]]
        shared_lib = aliases[self.staged["gnsrecord"]["path"]]
        participants = {
            "c_client": artifact("/run/" + build.PROBE, "7"),
            "c_service": artifact("/stage/lib/gnunet/libexec/gnunet-service-namecache", "6"),
            "rust_client": artifact("/cargo/debug/examples/namecache-client", "8"),
            "rust_service": artifact("/cargo/debug/gnunet-service-namecache", "9"),
        }
        report = {"participants": participants, "c_client_build": {"path": build.PROBE_BUILD}}
        rust = {"actors": {"rust_client": {"argv": ["cargo", "--example"]},
                           "rust_service": {"argv": ["cargo", "--bin"]}}, "compiler": {}, "host": {}}
        observations = Mock()
        observations.observed.return_value = b"{}"
        with (patch.object(SqliteServiceBuild, "reference_build", return_value=([], native_c, {}, {}, "0.29.1")),
              patch.object(SqliteServiceBuild, "rust_build", return_value=(PurePosixPath("/checkout"), [])),
              patch.object(SqliteServiceBuild, "check_probe", return_value=[probe_lib, shared_lib]) as probe):
            for direction, actors, native, mapped in (
                ("C-to-Rust", ("c_client", "rust_service", "rust_client"), "rust_service", []),
                ("Rust-to-C", ("rust_client", "c_service", "c_client"), "rust_client", [shared_lib]),
            ):
                with self.subTest(direction=direction):
                    observations.reset_mock()
                    probe.reset_mock()
                    expected = build.build_requirements(observations, {"implementation_inputs": {}}, report,
                                                        self.reference, rust, direction, mapped, aliases)
                    observations.observed.assert_called_once_with(report["c_client_build"])
                    probe.assert_called_once()
                    binaries = [participants[actor] for actor in actors]
                    if "c_service" in actors:
                        binaries.append(native_c)
                    self.assertEqual(expected.binaries, binaries)
                    self.assertEqual(expected.argv, rust["actors"][native]["argv"])
                    self.assertCountEqual(expected.refs, [probe_lib, shared_lib])


if __name__ == "__main__":
    unittest.main()
