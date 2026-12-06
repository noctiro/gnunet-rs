"""Check the DHT restart build projection and original SQLite plugin identity."""

from copy import deepcopy
from itertools import product
from pathlib import Path
import unittest
from unittest.mock import patch

from reference_test_support import configure_reference_imports

configure_reference_imports()

import dht_evidence as common
import dht_sqlite_evidence as dht


def ref(path):
    return {"path": str(path), "sha256": dht.sha(str(path).encode())}


def report_for(slot):
    actors = common.C_TARGETS.keys() | common.RUST_TARGETS.keys()
    return {
        "schema": 1, "kind": "official-c-dht", "reference_profile": "dht",
        "participants": {role: ref(f"/actors/{role}") for role in actors},
        "rust_build": {role: ref(f"/logs/{role}") for role in common.RUST_TARGETS},
        "source_revision": "0" * 40, "network": {"parent_netns": 1, "netns": 2},
        "status": "passed", "cases": {slot.case: {
            "direction": slot.direction, "cache": slot.cache.value,
            "status": "passed", "cleanup_errors": [], "owned_runtime_removed": True,
            "linux_image_capture": {"status": "matched", "matched": dht.dht_daemon_roles(slot.direction)},
        }},
    }


def reference_libraries():
    prefix = Path("/reference/stage")

    def libraries(families):
        return [ref(prefix / "lib" / (name + ".so.0.0.0")) | {"symlink": False} for _, name in families]

    plugins = [ref(prefix / "lib" / "gnunet" / name) | {"symlink": False} for name in common.DHT_PLUGINS]
    return {"build": "/reference/meson", "prefix": str(prefix), "libraries": libraries(common.BASE_LIBRARIES),
            "dht": {"libraries": libraries(common.DHT_LIBRARIES), "plugins": plugins}}


class DhtSqliteEvidence(unittest.TestCase):
    def test_projects_only_the_active_direction_and_keeps_plugin_input(self):
        participants = (
            ("C-to-Rust", {"rust_service", "rust_pils", "c_client", "c_put", "c_hello", "c_monitor"}, "rust_service"),
            ("Rust-to-C", {"c_service", "c_pils", "c_statistics", "rust_client", "rust_put", "rust_hello",
                           "rust_monitor"}, "rust_client"),
        )
        for cache, (direction, actors, native) in product(dht.SQLITE_MODES, participants):
            slot = dht.RestartSlot(cache, direction)
            with self.subTest(case=slot.case):
                report = report_for(slot)
                originals = {role: ref(f"/reference/meson/{role}") for role in common.C_TARGETS}
                rust = {"compiler": ref("/logs/rustc"), "host": {"system": "Linux", "machine": "x86_64"},
                        "actors": {role: {"argv": ["cargo", "build", role]} for role in common.RUST_TARGETS}}
                plugin = ref("/reference/meson/src/plugin/datacache/" + common.SQLITE_PLUGIN)
                retained_plugin = [] if direction == "C-to-Rust" else [plugin]
                processes = [{"role": role} for role in dht.dht_daemon_roles(direction)]
                with (patch.object(dht, "reference_build", return_value=([], originals, {}, "test")),
                      patch.object(dht, "rust_build_inputs", return_value=[]),
                      patch.object(dht, "runtime_processes", return_value=(processes, retained_plugin))):
                    projected = dht.project(None, {}, report, reference_libraries(), rust, slot)
                self.assertEqual({item["path"] for item in projected.binaries},
                                 {f"/actors/{role}" for role in actors}
                                 | {originals[role]["path"] for role in actors & originals.keys()})
                self.assertEqual(projected.inputs, tuple(retained_plugin))
                self.assertEqual(projected.argv[-1], native)

    def test_original_actor_set_disallows_aliases_and_substitutions(self):
        slot = dht.RestartSlot(dht.CacheMode.TEMPORARY, "Rust-to-C")
        expected = report_for(slot)
        self.assertIs(dht.run_records(expected, slot), expected["cases"][slot.case])
        for mutate in (
            lambda actors: actors.pop("c_pils"),
            lambda actors: actors.update(c_alias=actors.pop("c_pils")),
            lambda actors: actors.update(c_pils=actors["rust_pils"]),
            lambda actors: actors["c_pils"].update(sha256=actors["rust_pils"]["sha256"]),
        ):
            changed = deepcopy(expected)
            mutate(changed["participants"])
            with self.assertRaisesRegex(ValueError, "private DHT comparison result"):
                dht.run_records(changed, slot)

    def test_memory_slot_cannot_reuse_a_temporary_binding_or_run(self):
        memory = dht.RestartSlot(dht.CacheMode.MEMORY, "C-to-Rust")
        temporary = dht.RestartSlot(dht.CacheMode.TEMPORARY, memory.direction)
        self.assertEqual(dht.RestartSlot.from_receipt(memory.identity), memory)
        for key in ("requirement", "profile", "adapter"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "review slot"):
                dht.RestartSlot.from_receipt(memory.identity | {key: temporary.identity[key]})
        report = report_for(temporary)
        report["cases"][memory.case] = report["cases"].pop(temporary.case)
        with self.assertRaisesRegex(ValueError, "SQLite capture"):
            dht.run_records(report, memory)
        report = report_for(memory)
        report["cases"][memory.case]["linux_image_capture"] = {"status": "not-requested"}
        with self.assertRaisesRegex(ValueError, "SQLite capture"):
            dht.run_records(report, memory)

    def test_sqlite_module_binds_c_service_mapping_to_original_build(self):
        reference = reference_libraries()
        staged = common.stage_c_libraries(reference)
        plugin = next(row for row in reference["dht"]["plugins"] if row["path"].endswith(common.SQLITE_PLUGIN))
        util = reference["libraries"][0]
        files = [{}, *({"mapped_path": item["path"], "artifact": item} for item in (util, plugin))]
        projected = common.official_images({"mapped_files": files}, staged, "c_service", dht.CacheMode.TEMPORARY)
        self.assertEqual(projected[plugin["path"]], {
            "path": "/reference/meson/src/plugin/datacache/" + common.SQLITE_PLUGIN,
            "sha256": plugin["sha256"],
        })
        for rejected, actor, message in (
            (files[:-1], "c_service", "cache plugin"),
            (files, "c_pils", "cache plugin"),
            (files, "rust_service", "unbound C image"),
            (files + [files[-1]], "c_service", "unbound C image"),
            (files[:-1] + [files[-1] | {"mapped_path": "/alternative/sqlite.so"}], "c_service", "unbound C image"),
            (files[:-1] + [files[-1] | {"artifact": ref("/alternative/sqlite.so")}], "c_service", "unbound C image"),
        ):
            with self.subTest(actor=actor, message=message), self.assertRaisesRegex(ValueError, message):
                common.official_images({"mapped_files": rejected}, staged, actor, dht.CacheMode.TEMPORARY)
        plugin["symlink"] = True
        with self.assertRaisesRegex(ValueError, "staged DHT plugin identity"):
            common.stage_c_libraries(reference)


if __name__ == "__main__":
    unittest.main()
