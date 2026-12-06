#!/usr/bin/env python3
"""Local controls for gate integrity, not GNUnet interoperability evidence."""
import copy
from contextlib import contextmanager
from dataclasses import replace
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import release as gate
import statistics_persistence as persistence
import statistics_persistence_receipt as persistence_receipt
import statistics_watch_initial as watch
import statistics_watch_receipt as watch_receipt


def write_bundle_index(root, index):
    (root / "index.json").write_text(json.dumps(index))
    return gate.EvidenceBundle.read(root)


class Baseline:
    """Reviewed inputs shared by release and receipt tests."""


def setUpModule():
    Baseline.legacy = gate.read_data()
    Baseline.req, Baseline.survey, Baseline.schema, Baseline.lock = gate.read_requirements()
    Baseline.index = gate.load_json(gate.DATA / "release-evidence.json")


class ReleaseControls(Baseline, unittest.TestCase):
    def invalid_requirement(self, mutate):
        r = copy.deepcopy(self.req)
        mutate(r)
        with self.assertRaises(gate.Invalid):
            gate.validate_requirements(r, self.survey, self.schema, self.legacy)

    def test_full_external_floor_and_partial_cases_retained(self):
        cases = gate.validate_requirements(self.req, self.survey, self.schema, self.legacy)
        self.assertEqual((len(self.req["required_subsystems"]), len(self.req["required_foundations"])), (34, 8))
        self.assertEqual(len(self.req["registry_assignments"]), 677)
        self.assertEqual(len(self.req["unknowns"]), 734)
        self.assertEqual(len(cases), 156)
        self.assertEqual(len(self.survey["paths"]), 2193)
        self.assertFalse(self.req["C_helper_mapping_required"])

    def test_pending_inventory_blocks_even_empty_consistent_evidence(self):
        bundle = gate.EvidenceBundle.read(gate.ROOT, gate.DATA / "release-evidence.json")
        with patch.object(gate, "REVIEW_CATALOG_SHA256", None):
            report = gate.evaluate(self.req, [bundle], self.lock["requirements_sha256"], self.survey)
        self.assertFalse(report["release_ready"])
        self.assertEqual(len(report["unknown_contracts"]), 734)
        self.assertEqual(len(report["pending_cases"]) - report["draft_semantic_cases"], 156)
        self.assertEqual(report["draft_semantic_cases"], 147)
        self.assertEqual(len(report["pending_cases"]), 303)
        with self.assertRaises(gate.Invalid):
            gate.require_release(report)

    def test_reviewed_profiles_bind_current_source_paths(self):
        catalog = gate.reviewed_additions(self.req, self.survey, gate.semantic_summaries(self.req, self.survey),
                                          gate.DATA, None)
        for profile in catalog["profiles"]:
            with self.subTest(profile=profile["id"]):
                inputs = gate.implementation_inputs(gate.ROOT, profile["implementation_inputs"])
                self.assertIn("Cargo.lock", inputs)

    def test_no_helper_symbol_catalog_is_read_by_release_gate(self):
        # This test denies every attempted API-catalog read. The externally
        # complete owner projection remains a separate draft integrity input.
        original = gate.load_json
        def no_api(path):
            self.assertNotIn("spec/gnunet/api/", str(path))
            return original(path)
        with patch.object(gate, "load_json", no_api):
            req, survey, schema, _ = gate.read_requirements()
            gate.validate_requirements(req, survey, schema, self.legacy)

    def test_only_profile_inputs_invalidate_actor_and_package_bindings(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            paths = ("crates/actor/src/main.rs", "platform/package/manifest", "NOTICE.md")
            for path in (*paths, "ARCHITECTURE.md", "spec/gnunet/api/catalog.json"):
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                (root / path).write_text(path)
            scope = {"files": ["NOTICE.md"], "directories": ["crates/actor/src", "platform/package"]}
            original = gate.implementation_inputs(root, scope)
            self.assertEqual(set(original), set(paths))
            for path in ("ARCHITECTURE.md", "spec/gnunet/api/catalog.json"):
                (root / path).write_text("unrelated edit")
            self.assertEqual(gate.implementation_inputs(root, scope), original)
            for path in paths:
                (root / path).write_text("changed actor or package input")
            self.assertNotEqual(gate.implementation_inputs(root, scope), original)
            (root / "platform/package/manifest").unlink()
            with self.assertRaises(gate.Invalid):
                gate.implementation_inputs(root, scope)

    def test_owner_cannot_be_dropped_or_downgraded(self):
        self.invalid_requirement(lambda x: x["required_subsystems"].pop())
        self.invalid_requirement(lambda x: x["required_foundations"].pop())
        self.invalid_requirement(lambda x: x.update(C_helper_mapping_required=True))

    def test_all_numeric_aliases_and_zero_reference_identities_retained(self):
        self.invalid_requirement(lambda x: x["registry_assignments"].pop())
        def dedup(x):
            seen = set()
            x["registry_assignments"] = [r for r in x["registry_assignments"] if r["number"] not in seen and not seen.add(r["number"])]
        self.invalid_requirement(dedup)
        self.assertIn("PSYC_MESSAGE_HEADER", {x["id"] for x in self.req["registry_assignments"]})

    def test_nonregistry_and_zero_token_capabilities_cannot_disappear(self):
        self.invalid_requirement(lambda x: x["nonregistry_obligations"].pop())
        self.invalid_requirement(lambda x: x["unknowns"].__setitem__(slice(None), [r for r in x["unknowns"] if not r["id"].startswith("nonregistry:")]))
        for name in ["src/service/rest/identity_plugin.c", "src/service/transport/gnunet-communicator-http3.c"]:
            self.assertIn(name, self.survey["paths"])

    def test_unknowns_cannot_be_deleted_completed_or_waived(self):
        self.invalid_requirement(lambda x: x["unknowns"].pop())
        self.invalid_requirement(lambda x: x["unknowns"][0].update(status="complete"))
        self.invalid_requirement(lambda x: x.update(complete_semantic_inventory=True))
        self.invalid_requirement(lambda x: x["coverage_policy"].update(unknowns_may_be_waived_by_evidence=True))

    def test_generated_macro_non_C_and_supported_variant_review_remain_blocking(self):
        for suffix in ["generated-non-C", "build-platform-variants", "third-party-negotiation", "submodules-docs"]:
            self.invalid_requirement(lambda x, suffix=suffix: x["unknowns"].__setitem__(slice(None), [r for r in x["unknowns"] if r["id"] != "survey:" + suffix]))

    def test_contract_state_failure_profile_cases_cannot_shrink(self):
        self.invalid_requirement(lambda x: x["case_obligations"].pop())
        self.invalid_requirement(lambda x: x["reviewed_partial_operations"][0]["required_cases"].pop())
        self.invalid_requirement(lambda x: x["reviewed_partial_profiles"][-1]["required_operations"].pop())
        self.invalid_requirement(lambda x: x["case_obligations"][0].update(profile_direction_review="reviewed", evidence_slots=[]))

    def test_false_credit_and_unknown_extra_fields_rejected(self):
        self.invalid_requirement(lambda x: x.update(full_GNUnet_conformance_verified=True))
        r = copy.deepcopy(self.index)
        r["release_ready"] = True
        with tempfile.TemporaryDirectory() as temp:
            bundle = write_bundle_index(Path(temp), r)
            with self.assertRaises(gate.Invalid):
                gate.evaluate(self.req, [bundle], self.lock["requirements_sha256"], self.survey)

    def test_source_survey_is_not_active_or_semantically_complete(self):
        for field in ["compiled_active", "external_semantics_complete", "submodule_contents_reviewed"]:
            s = copy.deepcopy(self.survey)
            s[field] = True
            with self.assertRaises(gate.Invalid):
                gate.validate_requirements(self.req, s, self.schema, self.legacy)

    def test_new_implementation_status_cannot_rewrite_review_lock(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            (p / "release-lock.json").write_text(json.dumps({"schema": 1, "complete": True}))
            with self.assertRaises(gate.Invalid):
                gate.read_requirements(p)

    def test_duplicate_JSON_authority_fields_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / "x.json"
            p.write_text('{"result":"fail","result":"pass"}')
            with self.assertRaises(gate.Invalid):
                gate.load_json(p)

    def test_path_escape_absolute_and_directory_aliases_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "file").write_text("raw")
            (root / "alias").symlink_to(root, target_is_directory=True)
            for name in ["../file", "/file", "alias/file", "a//file", "."]:
                with self.assertRaises(gate.Invalid):
                    gate.regular(root, name)

    def test_missing_reference_schema_or_requirement_bytes_are_not_accepted(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ["release-lock.json", "release-requirements.json", "release-source-index.json", "release-evidence.schema.json"]:
                (root / name).write_bytes((gate.DATA / name).read_bytes())
            (root / "release-requirements.json").write_text("{}")
            with self.assertRaises(gate.Invalid):
                gate.read_requirements(root)


class ReceiptFixture(unittest.TestCase):
    """Synthetic frozen-file fixtures for receipt controls."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gnunet-external-receipt-")
        self.root = Path(self.tmp.name)
        self.req = copy.deepcopy(Baseline.req)
        self.survey = {"ref.c": {"kind": "file", "sha256": "1" * 64}}
        self.scope = {"files": ["src.rs"], "directories": []}
        for name in ["binary", "loaded", "raw", "observation", "review", "build-config", "build-receipt", "src.rs"]:
            (self.root / name).write_text("synthetic " + name)
        self.inputs = gate.implementation_inputs(self.root, self.scope)
        self.script = self.root / "adapter.py"
        self.script.write_text('import sys,json,hashlib\np=sys.argv[sys.argv.index("--receipt")+1]\nprint(json.dumps({"receipt_sha256":hashlib.sha256(open(p,"rb").read()).hexdigest(),"semantic_verdict":"pass"}))\n')
        self.adapter = {"id": "synthetic-test-only", "script": "adapter.py", "sha256": gate.sha(self.script), "review": "synthetic control, no protocol credit"}
        self.receipt = {"schema": 1, "kind": "external-boundary-receipt", "requirement": "core.init-loopback:case:1", "profile": "core-host-selfloop", "direction": "C-to-Rust", "adapter": self.adapter["id"], "result": "pass", "implementation_inputs": self.inputs, "reference_revision": gate.REVISION, "reference_inputs": self.survey, "build": {"profile": "synthetic", "argv": ["test-only"], "toolchain": {"python": "test"}, "binaries": [self.ref("binary")], "inputs": [self.ref("build-config")], "receipt": self.ref("build-receipt")}, "processes": [], "artifacts": [self.ref("raw")], "observation": self.ref("observation"), "review": self.ref("review")}
        self.case = next(x for x in self.req["case_obligations"] if x["id"] == self.receipt["requirement"])
        self.case["profile_direction_review"] = "reviewed"
        self.case["evidence_slots"] = [{key: self.receipt[key] for key in ("profile", "direction", "adapter")}]
        self.profile = next(x for x in self.req["reviewed_partial_profiles"] if x["id"] == "core-host-selfloop")
        self.profile["implementation_inputs"] = self.scope
        for role in self.profile["required_components"]:
            self.receipt["processes"].append({"role": role, "argv": ["synthetic-test"], "binary": self.ref("binary"), "binary_before": gate.sha(self.root / "binary"), "binary_after": gate.sha(self.root / "binary"), "exit_code": 0, "termination": "exited", "loaded_files_before": {"loaded": gate.sha(self.root / "loaded")}, "loaded_files_after": {"loaded": gate.sha(self.root / "loaded")}})
        self.path = self.root / "receipt.json"
        self.bind_review(self.case, self.profile)

    def tearDown(self):
        self.tmp.cleanup()

    def ref(self, name):
        return {"path": name, "sha256": gate.sha(self.root / name)}


    def bind_review(self, case, profile):
        review = gate.evidence_review(case, profile, self.receipt["direction"], self.adapter)
        (self.root / "review").write_text(json.dumps(review))
        self.receipt["review"] = self.ref("review")


    def verify(self, adapters=True, *, published_reference=None):
        raw = json.dumps(self.receipt).encode()
        self.path.write_bytes(raw)
        with patch.object(gate, "ROOT", self.root):
            return gate.verify_receipt(raw, self.path, {self.case["id"]: self.case},
                                       {self.profile["id"]: self.profile},
                                       lambda profile: gate.implementation_inputs(self.root, profile["implementation_inputs"]),
                                       self.survey, self.root, {self.adapter["id"]: self.adapter} if adapters else {},
                                       published_reference=published_reference)


class UdpReceiptControls(ReceiptFixture):
    def udp(self, family=4, direction="C-to-Rust"):
        self.adapter["id"] = "peer-udp-linux"
        slot = {"profile": f"udp-private-linux-ipv{family}-peer", "direction": direction, "adapter": self.adapter["id"]}
        self.case = {"id": "communicator.udp:case:1", "operation": "communicator.udp",
                     "contract": "real normal C UDP mixed peers", "profile_direction_review": "reviewed",
                     "evidence_slots": [slot]}
        self.profile.update(id=slot["profile"], required_operations=[self.case["operation"]],
                            required_components=["c-communicator", "rust-node"])
        actor = self.receipt["processes"][0]
        self.receipt.update(requirement=self.case["id"], **slot, processes=[
            actor | {"role": "c-communicator", "exit_code": 1},
            actor | {"role": "rust-node", "exit_code": 0},
        ])
        self.bind_review(self.case, self.profile)

    def test_exact_udp_communicator_status_in_pinned_reviewed_slots(self):
        for family in (4, 6):
            for direction in ("C-to-Rust", "Rust-to-C"):
                with self.subTest(family=family, direction=direction):
                    self.udp(family, direction)
                    self.assertEqual(self.verify(), (self.case["id"], self.profile["id"], direction, None))

    def test_udp_exit_one_does_not_match_other_roles_or_receipt_contexts(self):
        self.udp()
        for field, value in (("requirement", "communicator.udp:case:2"), ("adapter", "peer-tcp-linux"),
                             ("profile", "udp-private-linux-ipv6-multipeer"), ("direction", "mixed")):
            with self.subTest(field=field), self.assertRaisesRegex(gate.Invalid, "owned process failed"):
                gate.verify_receipt_artifacts(self.receipt | {field: value}, self.root)
        for role in ("c-transport", "rust-node"):
            with self.subTest(role=role), self.assertRaisesRegex(gate.Invalid, "owned process failed"):
                communicator, node = self.receipt["processes"]
                receipt = self.receipt | {"processes": [communicator | {"role": role}, node]}
                gate.verify_receipt_artifacts(receipt, self.root)

    def test_udp_exception_requires_original_natural_status(self):
        self.udp()
        communicator = self.receipt["processes"][0]
        for code in (0, 2, -15, True, 1.0, "1"):
            with self.subTest(exit_code=code), self.assertRaisesRegex(gate.Invalid, "owned process failed"):
                communicator["exit_code"] = code
                self.verify()
        communicator.update(exit_code=1, termination="forced")
        with self.assertRaisesRegex(gate.Invalid, "owned process failed"):
            self.verify()

    def test_udp_exit_one_does_not_authorize_pinned_or_published_origins(self):
        self.udp()
        self.receipt["reference_revision"] = "0" * 40
        with self.assertRaisesRegex(gate.Invalid, "reference inputs/version omitted or drifted"):
            self.verify()

        identity = gate.published_target().identity()
        files = {name: self.ref("raw") for name in gate.PUBLICATION_FILES}
        for name in ("archive", "signature"):
            files[name]["sha256"] = identity[name + "_sha256"]
        self.receipt.pop("reference_revision")
        self.receipt.pop("reference_inputs")
        source = identity | {"source_tree_sha256": "a" * 64, "version": "0.0.0"}
        self.receipt.update(schema=2, published_reference={"source": source, "files": files})
        with self.assertRaisesRegex(gate.Invalid, "no reviewed signed package"):
            self.verify()
        with self.assertRaisesRegex(gate.Invalid, "published reference differs from the reviewed release"):
            self.verify(published_reference=identity)
        source["version"] = identity["version"]
        with self.assertRaisesRegex(gate.Invalid, "no reviewed evidence slot"):
            self.verify(published_reference=identity)


class ReceiptControls(ReceiptFixture):
    def rejected(self, mutate):
        mutate(self.receipt)
        with self.assertRaises(gate.Invalid):
            self.verify()

    def test_synthetic_integrity_fixture_checks_exact_frozen_receipt(self):
        self.assertEqual(self.verify(), ("core.init-loopback:case:1", "core-host-selfloop", "C-to-Rust", None))

    def test_draft_FS_receipt_cannot_impersonate_reviewed_case_or_profile(self):
        self.rejected(lambda x: x.update(requirement="fs:uri-chk:case:1", profile="fs-artifact-uri"))

    def test_raw_pass_without_reviewed_adapter_never_awards_credit(self):
        with self.assertRaises(gate.Invalid):
            self.verify(adapters=False)

    def test_current_gate_registers_no_historical_receipt_as_current(self):
        self.assertEqual(self.req["evidence_adapters"], [])
        self.assertEqual(Baseline.index["records"], [])

    def test_old_or_partial_implementation_source_map_rejected(self):
        self.rejected(lambda x: x.update(implementation_inputs={}))

    def test_reference_revision_and_full_reference_map_are_required(self):
        self.rejected(lambda x: x.update(reference_revision="old"))
        self.receipt["reference_revision"] = gate.REVISION
        self.rejected(lambda x: x.update(reference_inputs={}))

    def test_actual_binary_drift_cannot_be_relabelled_as_same_actor(self):
        self.rejected(lambda x: x["processes"][0].update(binary_after="0" * 64))

    def test_process_image_must_match_a_built_binary(self):
        image = self.ref("observation")
        self.receipt["processes"][0].update(binary=image, binary_before=image["sha256"],
                                            binary_after=image["sha256"])
        with self.assertRaisesRegex(gate.Invalid, "absent from the build provenance"):
            self.verify()

    def test_loaded_file_drift_is_not_success(self):
        self.rejected(lambda x: x["processes"][0].update(loaded_files_after={}))

    def test_failure_force_or_live_actor_invalidates_passing_receipt(self):
        self.rejected(lambda x: x["processes"][0].update(exit_code=-11))
        self.receipt["processes"][0]["exit_code"] = 0
        self.rejected(lambda x: x["processes"][0].update(termination="forced"))

    def test_duplicate_or_missing_roles_and_C_substitution_rejected(self):
        self.rejected(lambda x: x["processes"].append(copy.deepcopy(x["processes"][0])))
        self.receipt["processes"].pop()
        self.rejected(lambda x: x["processes"].pop())

    def test_forbidden_data_plane_substitution_rejected(self):
        p = copy.deepcopy(self.receipt["processes"][0]);p["role"] = "mock-core-service"
        self.rejected(lambda x: x["processes"].append(p))

    def test_artifact_tamper_missing_review_and_empty_build_rejected(self):
        (self.root / "raw").write_text("changed")
        with self.assertRaises(gate.Invalid):
            self.verify()
        self.receipt["artifacts"] = [self.ref("raw")]
        (self.root / "review").unlink()
        with self.assertRaises(gate.Invalid):
            self.verify()

    def test_unbound_adapter_source_rejected(self):
        self.script.write_text("print('pass')")
        with self.assertRaises(gate.Invalid):
            self.verify()

    def test_wrong_profile_unknown_direction_and_case_rejected(self):
        self.rejected(lambda x: x.update(direction="C-ABI-helper"))
        self.receipt["direction"] = "C-to-Rust"
        self.rejected(lambda x: x.update(requirement="new-private-capability"))

    def test_pending_case_cannot_receive_evidence(self):
        self.case["profile_direction_review"] = "pending"
        with self.assertRaisesRegex(gate.Invalid, "no reviewed evidence slot"):
            self.verify()

    def test_reviewed_slot_does_not_allow_another_valid_direction_or_adapter(self):
        self.receipt["direction"] = "Rust-to-C"
        with self.assertRaisesRegex(gate.Invalid, "no reviewed evidence slot"):
            self.verify()
        self.receipt["direction"] = "C-to-Rust"
        # Even a registered and pinned adapter can only verify its reviewed slot.
        self.adapter["id"] = self.receipt["adapter"] = "another-adapter"
        with self.assertRaisesRegex(gate.Invalid, "no reviewed evidence slot"):
            self.verify()

    def test_boolean_schema_cannot_impersonate_numeric_version(self):
        self.rejected(lambda x: x.update(schema=True))

    def test_duplicate_case_direction_does_not_inflate_coverage(self):
        self.survey = Baseline.survey["paths"]
        self.receipt["reference_inputs"] = self.survey
        self.verify()
        self.req["evidence_adapters"] = [self.adapter]
        index = {"schema": 1, "kind": "external-release-evidence-index", "requirements_sha256": "a" * 64,
                 "records": [self.ref("receipt.json"), self.ref("receipt.json")]}
        bundle = write_bundle_index(self.root, index)
        with patch.object(gate, "ROOT", self.root), patch.object(gate, "REVIEW_CATALOG_SHA256", None):
            with self.assertRaisesRegex(gate.Invalid, "duplicate evidence receipt"):
                gate.evaluate(self.req, [bundle], "a" * 64, Baseline.survey)

    def test_empty_build_provenance_does_not_pass(self):
        self.rejected(lambda x: x["build"].update(argv=[]))

    def test_evidence_cannot_bind_to_another_requirement_version(self):
        index = copy.deepcopy(Baseline.index)
        index["requirements_sha256"] = "0" * 64
        bundle = write_bundle_index(self.root, index)
        with self.assertRaisesRegex(gate.Invalid, "evidence for different requirements"):
            gate.evaluate(self.req, [bundle], Baseline.lock["requirements_sha256"], Baseline.survey)

    def test_generated_configuration_or_dependency_drift_rejected(self):
        (self.root / "build-config").write_text("new configuration")
        with self.assertRaises(gate.Invalid):
            self.verify()

    def test_missing_actual_build_receipt_rejected(self):
        (self.root / "build-receipt").unlink()
        with self.assertRaises(gate.Invalid):
            self.verify()

    def test_empty_generated_build_input_map_rejected(self):
        self.rejected(lambda x: x["build"].update(inputs=[]))

    def test_duplicate_semantic_verdict_fields_rejected(self):
        with self.assertRaises(gate.Invalid):
            gate.decode_json('{"semantic_verdict":"fail","semantic_verdict":"pass"}')

    def test_unknown_receipt_credit_fields_rejected(self):
        self.rejected(lambda x: x.update(full_GNUnet_conformance_verified=True))


class EvidenceBundleControls(ReceiptFixture):
    def setUp(self):
        super().setUp()
        self.req["evidence_adapters"] = [self.adapter]
        self.case["evidence_slots"].append(dict(self.case["evidence_slots"][0], direction="Rust-to-C"))
        self.forward = self.write_bundle("forward", "C-to-Rust")
        self.reverse = self.write_bundle("reverse", "Rust-to-C")

    def write_bundle(self, name, direction):
        root = self.root / name
        root.mkdir()
        receipt = dict(self.receipt, direction=direction, reference_inputs=Baseline.survey["paths"])
        for path in {ref["path"] for ref in gate.receipt_files(receipt)}:
            shutil.copyfile(self.root / path, root / path)
        review = gate.evidence_review(self.case, self.profile, direction, self.adapter)
        (root / "review").write_text(json.dumps(review))
        receipt["review"] = {"path": "review", "sha256": gate.sha(root / "review")}
        path = root / self.path.name
        path.write_text(json.dumps(receipt))
        return write_bundle_index(root, dict(Baseline.index,
                                             records=[{"path": path.name, "sha256": gate.sha(path)}]))

    def evaluate_bundles(self, *bundles):
        with patch.object(gate, "ROOT", self.root), patch.object(gate, "REVIEW_CATALOG_SHA256", None):
            return gate.evaluate(self.req, bundles, Baseline.lock["requirements_sha256"],
                                 Baseline.survey)

    def test_distinct_slots_with_the_same_receipt_and_artifact_paths(self):
        report = self.evaluate_bundles(self.forward, self.reverse)
        self.assertEqual(report["integrity_checked_receipts"], 2)
        self.assertNotIn(self.case["id"], report["pending_cases"])
        self.assertFalse(report["release_ready"])

    def test_duplicate_slot_across_bundles_is_rejected(self):
        root = self.root / "duplicate"
        shutil.copytree(self.forward.root, root)
        with self.assertRaisesRegex(gate.Invalid, "duplicate case/profile/direction/reference"):
            self.evaluate_bundles(self.forward, gate.EvidenceBundle.read(root))

    def test_missing_file_cannot_be_resolved_from_a_different_root(self):
        (self.reverse.root / "raw").unlink()
        with self.assertRaisesRegex(gate.Invalid, "missing/nonregular file: raw"):
            self.evaluate_bundles(self.forward, self.reverse)

    def test_earlier_index_is_rechecked_after_later_bundle(self):
        verify = gate.verify_receipt

        def change_index(raw, path, *args, **kwargs):
            key = verify(raw, path, *args, **kwargs)
            if path.parent == self.reverse.root:
                self.forward.index_path.write_bytes(self.forward.index_bytes + b"\n")
            return key

        with patch.object(gate, "verify_receipt", side_effect=change_index):
            with self.assertRaisesRegex(gate.Invalid, "evidence index changed during release verification"):
                self.evaluate_bundles(self.forward, self.reverse)


class ReviewedCatalogControls(ReceiptFixture):
    """Synthetic catalog fixtures, isolated from canonical approval."""

    def setUp(self):
        super().setUp()
        operation_id = "statistics.synthetic-observation"
        profile_id = "synthetic-profile"
        self.case_id = operation_id + ":case:1"
        self.baseline = copy.deepcopy(Baseline.req)
        self.catalog_survey = copy.deepcopy(Baseline.survey)
        self.catalog_survey["paths"].update(self.survey)
        self.catalog = {
            "schema": 2, "kind": "external-release-review-catalog",
            "stage2_lock_sha256": gate.RELEASE_LOCK_SHA256, "reference_revision": gate.REVISION,
            "operations": [{
                "id": operation_id, "owner": "statistics", "contract": "Synthetic operation",
                "source_refs": [{"path": "ref.c", "sha256": self.survey["ref.c"]["sha256"],
                                 "start_line": 1, "end_line": 1, "anchor": "fixture"}],
            }],
            "profiles": [{
                "id": profile_id, "required_operations": [operation_id],
                "required_components": [row["role"] for row in self.receipt["processes"]],
                "forbidden_data_plane_substitutions": ["synthetic-forbidden-role"],
                "implementation_inputs": self.scope,
            }],
            "cases": [{
                "id": self.case_id, "operation": operation_id, "contract": "Synthetic case",
                "evidence_slots": [{"profile": profile_id, "direction": self.receipt["direction"],
                                    "adapter": self.adapter["id"]}],
            }],
            "adapters": [self.adapter],
            "dispositions": [],
        }
        self.receipt.update(requirement=self.case_id, profile=profile_id,
                            reference_inputs=self.catalog_survey["paths"])
        self.bind_review(self.catalog["cases"][0], self.catalog["profiles"][0])
        for row in self.baseline["semantic_inventories"]:
            destination = self.root / row["path"]
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((gate.DATA / row["path"]).read_bytes())
        self.catalog_path = self.root / gate.REVIEW_CATALOG_NAME

    def evaluate_catalog(self, records=(), pinned=True, expected_digest=None, reference_source=None):
        self.catalog_path.write_text(json.dumps(self.catalog))
        pin = (expected_digest or gate.sha(self.catalog_path)) if pinned else None
        bundle = write_bundle_index(self.root, dict(Baseline.index, records=list(records)))
        with patch.object(gate, "ROOT", self.root), patch.object(gate, "REVIEW_CATALOG_SHA256", pin):
            return gate.evaluate(self.baseline, [bundle], Baseline.lock["requirements_sha256"],
                                 self.catalog_survey, self.root, reference_source)

    def test_review_catalog_cannot_self_pin_even_if_its_evidence_is_provided(self):
        report = self.evaluate_catalog(pinned=False)
        self.assertNotIn("reviewed_additions", report)
        self.assertNotIn(self.case_id, report["pending_cases"])
        self.path.write_text(json.dumps(self.receipt))
        with self.assertRaisesRegex(gate.Invalid, "unknown case/direction"):
            self.evaluate_catalog([self.ref(self.path.name)], pinned=False)

    def test_shared_implementation_inputs_preserve_concrete_slot_binding(self):
        self.path.write_text(json.dumps(self.receipt))
        record = self.ref(self.path.name)
        self.catalog["implementation_input_scopes"] = {"native-build": self.scope}
        self.catalog["profiles"][0]["implementation_inputs"] = "native-build"
        self.assertEqual(self.evaluate_catalog([record])["integrity_checked_receipts"], 1)
        self.catalog["implementation_input_scopes"] = {"unused-build": self.scope}
        with self.assertRaisesRegex(gate.Invalid, "unknown implementation input scope"):
            self.evaluate_catalog([record])

    def test_pinned_catalog_authorizes_exact_evidence_without_displacing_the_floor(self):
        pending = self.evaluate_catalog()
        self.assertIn(self.case_id, pending["pending_cases"])
        self.assertEqual(pending["reviewed_additions"]["cases"], [self.case_id])
        self.path.write_text(json.dumps(self.receipt))
        report = self.evaluate_catalog([self.ref(self.path.name)])
        self.assertEqual(report["integrity_checked_receipts"], 1)
        self.assertEqual(report["pending_cases"], [x for x in pending["pending_cases"] if x != self.case_id])
        self.assertEqual(report["unknown_contracts"], [x["id"] for x in self.baseline["unknowns"]])
        self.assertEqual(report["retained_state_failure_cases"], len(self.baseline["case_obligations"]))
        self.assertEqual(self.baseline, Baseline.req)
        self.assertFalse(report["release_ready"])
        self.receipt["direction"] = "Rust-to-C"
        self.path.write_text(json.dumps(self.receipt))
        with self.assertRaisesRegex(gate.Invalid, "no reviewed evidence slot"):
            self.evaluate_catalog([self.ref(self.path.name)])

    def test_independent_bundles_keep_verified_slots_and_recheck_their_build_inputs(self):
        self.catalog_path.write_text(json.dumps(self.catalog))
        self.path.write_text(json.dumps(self.receipt))
        write_bundle_index(self.root, dict(Baseline.index, records=[self.ref(self.path.name)]))
        invalid = self.root / "invalid"
        invalid.mkdir()
        (invalid / "index.json").write_text("{}")
        args = (self.baseline, [self.root, invalid], Baseline.lock["requirements_sha256"],
                self.catalog_survey, self.root, None)

        with (patch.object(gate, "ROOT", self.root),
              patch.object(gate, "REVIEW_CATALOG_SHA256", gate.sha(self.catalog_path))):
            good, bad = gate.independent_reports(*args)
            self.assertEqual(good["report"]["integrity_checked_receipts"], 1)
            self.assertIn("invalid fields: evidence index", bad["error"])

            read = gate.EvidenceBundle.read

            def change_after_first_check(root):
                if root == invalid:
                    (self.root / "src.rs").write_text("changed after the valid bundle")
                return read(root)

            with patch.object(gate.EvidenceBundle, "read", side_effect=change_after_first_check):
                stale, bad = gate.independent_reports(*args)
            self.assertNotIn("report", stale)
            self.assertIn("profile inputs changed during release verification", stale["error"])
            self.assertIn("invalid fields: evidence index", bad["error"])

    def test_catalog_rejects_wrong_pin_wrong_baseline_and_waiver(self):
        with self.assertRaisesRegex(gate.Invalid, "digest mismatch"):
            self.evaluate_catalog(expected_digest="1" * 64)
        self.catalog["stage2_lock_sha256"] = "1" * 64
        with self.assertRaisesRegex(gate.Invalid, "different release baseline"):
            self.evaluate_catalog()
        self.catalog["stage2_lock_sha256"] = gate.RELEASE_LOCK_SHA256
        self.catalog["unknowns"] = []
        with self.assertRaisesRegex(gate.Invalid, "invalid fields: review catalog"):
            self.evaluate_catalog()

    def test_catalog_rejects_legacy_and_draft_identity_collisions(self):
        operation = self.catalog["operations"][0]
        operation["id"] = self.baseline["reviewed_partial_operations"][0]["id"]
        with self.assertRaisesRegex(gate.Invalid, "reuses an existing identity"):
            self.evaluate_catalog()
        operation["id"] = gate.semantic_summaries(self.baseline, self.catalog_survey)[0]["draft_operations"][0]
        with self.assertRaisesRegex(gate.Invalid, "changed the retained semantic operation"):
            self.evaluate_catalog()

    def test_reviewed_retained_case_waits_for_its_receipt(self):
        original = next(x for x in self.baseline["case_obligations"] if x["id"] == self.case["id"])
        self.catalog["operations"].clear()
        case = self.catalog["cases"][0]
        case.update(id=original["id"], operation=original["operation"], contract=original["contract"])
        profile = self.catalog["profiles"][0]
        profile["required_operations"] = [case["operation"]]
        self.receipt["requirement"] = case["id"]
        self.bind_review(case, profile)
        pending = self.evaluate_catalog()
        self.assertEqual(pending["pending_cases"].count(case["id"]), 1)
        self.assertEqual(pending["retained_state_failure_cases"], len(self.baseline["case_obligations"]))
        self.path.write_text(json.dumps(self.receipt))
        record = self.ref(self.path.name)
        report = self.evaluate_catalog([record])
        self.assertEqual(report["integrity_checked_receipts"], 1)
        self.assertNotIn(case["id"], report["pending_cases"])
        self.assertFalse(report["release_ready"])
        case["contract"] = "narrower contract"
        with self.assertRaisesRegex(gate.Invalid, "changed the retained case contract"):
            self.evaluate_catalog([record])

    def test_retained_profile_cannot_drop_required_operations_or_roles(self):
        profile = self.catalog["profiles"][0]
        profile.update(id=self.profile["id"], required_operations=self.profile["required_operations"])
        profile["required_components"] = self.profile["required_components"][:-1]
        with self.assertRaisesRegex(gate.Invalid, "review reduced the retained profile"):
            self.evaluate_catalog()
        profile["required_components"] = self.profile["required_components"]
        profile["forbidden_data_plane_substitutions"] = self.profile["forbidden_data_plane_substitutions"]
        profile["required_operations"] = self.profile["required_operations"][:-1]
        with self.assertRaisesRegex(gate.Invalid, "review reduced the retained profile"):
            self.evaluate_catalog()

    def test_reference_only_classification_preserves_registry_floor(self):
        row = {"id": "registry:TRANSPORT_XU_MESSAGE", "decision": "reference-only",
               "reason": "Fixture for a source-reviewed inactive registration",
               "source_refs": self.catalog["operations"][0]["source_refs"]}
        self.catalog["dispositions"].append(row)
        report = self.evaluate_catalog()
        self.assertNotIn(row["id"], report["unknown_contracts"])
        self.assertEqual(report["registry_assignments"], len(self.baseline["registry_assignments"]))
        self.assertIn(row["id"], {x["id"] for x in self.baseline["unknowns"]})
        for forbidden in ("owner:statistics", "registry:CORE_INIT", "registry:FS_CADET_QUERY"):
            row["id"] = forbidden
            with self.assertRaisesRegex(gate.Invalid, "required behavior"):
                self.evaluate_catalog()

    def test_mapped_registry_obligation_cannot_omit_retained_cases(self):
        self.catalog["dispositions"].append(
            {"id": "registry:CORE_INIT", "decision": "covered-by-cases",
             "reason": "Synthetic unrelated case does not cover CORE INIT",
             "source_refs": self.catalog["operations"][0]["source_refs"],
             "cases": [self.case_id]})
        with self.assertRaisesRegex(gate.Invalid, "omits retained operation cases"):
            self.evaluate_catalog()

    def test_source_bound_draft_case_can_be_reviewed_without_replacing_its_contract(self):
        inventory = gate.semantic_summaries(self.baseline, self.catalog_survey)[0]
        case = inventory["cases"]["fs:uri-chk:case:1"]
        operation = inventory["operations"][case["operation"]]
        self.catalog["operations"] = [{key: operation[key]
                                       for key in ("id", "owner", "contract", "source_refs")}]
        profile = self.catalog["profiles"][0]
        original = inventory["profiles"]["fs-artifact-uri"]
        profile.update(id=original["id"], required_operations=original["required_operations"])
        self.catalog["cases"] = [{key: case[key] for key in ("id", "operation", "contract")} |
                                 {"evidence_slots": [{"profile": profile["id"], "direction": "artifact",
                                                      "adapter": self.adapter["id"]}]}]
        self.receipt.update(requirement=case["id"], profile=profile["id"], direction="artifact")
        self.bind_review(self.catalog["cases"][0], profile)
        self.path.write_text(json.dumps(self.receipt))
        record = self.ref(self.path.name)
        report = self.evaluate_catalog([record], reference_source=None)
        self.assertNotIn(case["id"], report["pending_cases"])
        self.assertIn(operation["id"], report["pending_semantic_review"])
        slot = self.catalog["cases"][0]["evidence_slots"][0]
        slot["direction"] = "mixed"
        with self.assertRaisesRegex(gate.Invalid, "outside the retained draft profile or direction"):
            self.evaluate_catalog(reference_source=None)

    def test_slot_binding_rejects_changed_contract_but_not_additional_slot(self):
        self.path.write_text(json.dumps(self.receipt))
        ref = self.ref(self.path.name)
        case = self.catalog["cases"][0]
        case["evidence_slots"].append(dict(case["evidence_slots"][0], direction="Rust-to-C"))
        self.assertEqual(self.evaluate_catalog([ref])["integrity_checked_receipts"], 1)
        case["contract"] = "Changed contract for the same case"
        with self.assertRaisesRegex(gate.Invalid, "does not bind the reviewed slot"):
            self.evaluate_catalog([ref])

    def test_catalog_requires_compatible_reachable_profiles_slots_and_adapters(self):
        slot = self.catalog["cases"][0]["evidence_slots"][0]
        profile = self.catalog["profiles"][0]
        self.catalog["profiles"].append(dict(profile, id="unused-profile"))
        with self.assertRaisesRegex(gate.Invalid, "unreachable authority"):
            self.evaluate_catalog()
        self.catalog["profiles"].pop()
        self.catalog["cases"][0]["evidence_slots"].append(dict(slot))
        with self.assertRaisesRegex(gate.Invalid, "duplicate reviewed evidence slot"):
            self.evaluate_catalog()
        self.catalog["cases"][0]["evidence_slots"].pop()
        slot["adapter"] = "absent"
        with self.assertRaisesRegex(gate.Invalid, "unrelated profile, direction or adapter"):
            self.evaluate_catalog()

    def test_catalog_checks_original_source_and_adapter_pins_before_any_receipt(self):
        ref = self.catalog["operations"][0]["source_refs"][0]
        original = ref["sha256"]
        ref["sha256"] = "0" * 64
        with self.assertRaisesRegex(gate.Invalid, "absent or hash differs"):
            self.evaluate_catalog()
        ref["sha256"] = original
        self.script.write_text("print('changed adapter')")
        with self.assertRaisesRegex(gate.Invalid, "digest mismatch"):
            self.evaluate_catalog()



class SemanticDraftControls(unittest.TestCase):
    """Actual pending catalog mutations; no protocol/runtime completion proof."""
    @classmethod
    def setUpClass(cls):
        cls.req, cls.survey, cls.schema, cls.lock = gate.read_requirements()
        cls.legacy = gate.read_data()
        cls.path = gate.DATA / cls.req["semantic_inventories"][0]["path"]
        cls.inventory = gate.load_json(cls.path)

    def invalid_inventory(self, mutate):
        row = copy.deepcopy(self.inventory)
        mutate(row)
        with self.assertRaises(gate.Invalid):
            gate.validate_inventory(row, self.req["registry_assignments"], self.survey["paths"], gate.REVISION, gate.DIRECTIONS)

    def test_canonical_draft_counts_and_original_floor_are_distinct(self):
        gate.validate_requirements(self.req, self.survey, self.schema, self.legacy)
        rows = gate.semantic_summaries(self.req, self.survey)
        self.assertEqual(len(rows), 1)
        self.assertEqual((len(rows[0]["draft_operations"]), len(rows[0]["draft_cases"]), len(rows[0]["draft_profiles"]), len(rows[0]["draft_registry_classifications"])), (38, 147, 18, 23))
        self.assertEqual(len(self.req["unknowns"]), 734)
        self.assertEqual(len(self.req["case_obligations"]), 156)
        self.assertEqual(self.req["evidence_adapters"], [])

    def test_draft_review_and_owner_complete_claims_are_rejected(self):
        self.invalid_inventory(lambda x: x.update(review_state="reviewed"))
        self.invalid_inventory(lambda x: x.update(owner_review_complete=True))
        self.invalid_inventory(lambda x: x.update(full_GNUnet_conformance_verified=True))

    def test_case_operation_profile_and_registry_cannot_self_review(self):
        for key in ["operations", "cases", "profiles", "registry_classifications"]:
            self.invalid_inventory(lambda x, key=key: x[key][0].update(review_state="reviewed"))
        self.invalid_inventory(lambda x: x["cases"][0].update(profile_direction_review="reviewed"))
        self.invalid_inventory(lambda x: x["cases"][0].update(evidence_slots=[{"profile": "fs-artifact-uri", "direction": "artifact"}]))

    def test_missing_sources_wrong_hash_unknown_path_and_invalid_line_are_rejected(self):
        self.invalid_inventory(lambda x: x["operations"][0].update(source_refs=[]))
        self.invalid_inventory(lambda x: x["operations"][0]["source_refs"][0].update(sha256="0" * 64))
        self.invalid_inventory(lambda x: x["operations"][0]["source_refs"][0].update(path="src/unknown.c"))
        self.invalid_inventory(lambda x: x["operations"][0]["source_refs"][0].update(start_line=True))
        self.invalid_inventory(lambda x: x["operations"][0]["source_refs"][0].update(start_line=100, end_line=1))

    def test_actual_missing_or_changed_original_source_is_rejected(self):
        from semantic import source_ref
        row = copy.deepcopy(self.inventory["operations"][0]["source_refs"][0])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with self.assertRaises(gate.Invalid):
                source_ref(row, self.survey["paths"], root)
            target = root / row["path"]
            target.parent.mkdir(parents=True)
            target.write_text("changed original source")
            with self.assertRaises(gate.Invalid):
                source_ref(row, self.survey["paths"], root)

    def test_actual_source_anchor_and_alias_are_checked(self):
        from semantic import source_ref
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / "src.c"
            target.write_text("first\nactual-anchor\n")
            row = {"path": "src.c", "sha256": gate.sha(target), "start_line": 2, "end_line": 2, "anchor": "actual-anchor"}
            survey = {"src.c": {"kind": "file", "sha256": gate.sha(target)}}
            source_ref(row, survey, root)
            row["anchor"] = "invented-anchor"
            with self.assertRaises(gate.Invalid):
                source_ref(row, survey, root)
            row["anchor"] = "actual-anchor"
            target.rename(root / "real.c")
            target.symlink_to(root / "real.c")
            with self.assertRaises(gate.Invalid):
                source_ref(row, survey, root)

    def test_omitted_registry_case_operation_and_profile_are_rejected(self):
        for key in ["registry_classifications", "cases", "operations", "profiles"]:
            self.invalid_inventory(lambda x, key=key: x[key].pop())

    def test_duplicate_identity_and_numeric_assignment_tamper_are_rejected(self):
        self.invalid_inventory(lambda x: x["cases"].append(copy.deepcopy(x["cases"][0])))
        self.invalid_inventory(lambda x: x["registry_classifications"][0].update(number=True))
        self.invalid_inventory(lambda x: x["registry_classifications"][0].update(number=65535))
        self.invalid_inventory(lambda x: x["registry_classifications"][0].update(unknown_obligation="owner:fs"))

    def test_wrong_profile_direction_and_case_membership_are_rejected(self):
        self.invalid_inventory(lambda x: x["cases"][0].update(profile_candidates=["fs-invented"]))
        self.invalid_inventory(lambda x: x["profiles"][0].update(candidate_directions=["C-ABI-helper"]))
        self.invalid_inventory(lambda x: x["profiles"][0]["required_operations"].pop())
        self.invalid_inventory(lambda x: x["operations"][0]["case_ids"].pop())
        self.invalid_inventory(lambda x: x["cases"][0].update(operation="fs:foreign"))

    def test_normative_inventory_file_tamper_missing_and_requirement_omission_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            row = self.req["semantic_inventories"][0]
            target = root / row["path"]
            target.parent.mkdir(parents=True)
            target.write_text("{}")
            with self.assertRaises(gate.Invalid):
                gate.semantic_summaries(self.req, self.survey, root)
            target.unlink()
            with self.assertRaises(gate.Invalid):
                gate.semantic_summaries(self.req, self.survey, root)
        changed = copy.deepcopy(self.req)
        changed["semantic_inventories"] = []
        with self.assertRaises(gate.Invalid):
            gate.validate_requirements(changed, self.survey, self.schema, self.legacy)

    def test_rehashed_catalog_cannot_change_trusted_requirement_reference(self):
        changed = copy.deepcopy(self.req)
        changed["semantic_inventories"][0]["sha256"] = "0" * 64
        with self.assertRaises(gate.Invalid):
            gate.validate_requirements(changed, self.survey, self.schema, self.legacy)

    def test_historical_stage1_is_readable_but_not_a_canonical_downgrade(self):
        history = gate.DATA / "history/stage1"
        req, survey, schema, lock = gate.read_requirements(history, historical=True)
        self.assertEqual(req["schema"], 1)
        self.assertEqual(len(gate.validate_requirements(req, survey, schema, self.legacy, history)), 156)
        with self.assertRaises(gate.Invalid):
            gate.read_requirements(history)
        with patch.object(gate, "REVIEW_CATALOG_SHA256", "a" * 64):
            bundle = gate.EvidenceBundle.read(gate.ROOT, history / "release-evidence.json")
            report = gate.evaluate(req, [bundle], lock["requirements_sha256"], survey, history)
        self.assertNotIn("reviewed_additions", report)
        self.assertEqual((len(report["unknown_contracts"]), len(report["pending_cases"]), report["semantic_inventories"]), (734, 156, 0))
        with self.assertRaises(gate.Invalid):
            gate.require_release(report)

    def test_unknowns_and_pending_slots_derive_readiness_instead_of_status_credit(self):
        self.assertEqual(gate.release_state(["owner:fs"], [], [], True), (False, False))
        self.assertEqual(gate.release_state([], ["case"], [], True), (True, False))
        self.assertEqual(gate.release_state([], [], ["draft-profile"], True), (False, False))
        self.assertEqual(gate.release_state([], [], [], False), (True, False))
        # Predicate control only: production first validates the preserved floor,
        # review authority and every actual receipt. This is no protocol proof.
        self.assertEqual(gate.release_state([], [], [], True), (True, True))

    def test_optional_helper_does_not_erase_required_extraction_or_unknowns(self):
        operations = {x["id"]: x for x in self.inventory["operations"]}
        self.assertEqual(operations["fs:optional-helper-ipc"]["necessity"], "selected-external-boundary")
        self.assertEqual(operations["fs:scan-extract"]["necessity"], "always")
        self.assertEqual(len([x for x in self.inventory["registry_classifications"] if x["id"].startswith("FS_PUBLISH_HELPER_")]), 7)
        self.assertEqual(len([x for x in self.req["unknowns"] if x["id"].startswith("registry:FS_PUBLISH_HELPER_")]), 7)

    def test_conditional_helper_nonselection_cannot_self_waive_review(self):
        row = next(x for x in self.inventory["profiles"] if x["id"] == "fs-optional-official-helper")
        self.assertEqual(row["review_state"], "draft")
        def claim_nonselection(value):
            profile = next(x for x in value["profiles"] if x["id"] == "fs-optional-official-helper")
            profile["selection_state"] = "not-selected"
        self.invalid_inventory(claim_nonselection)
        def erase_condition(value):
            operation = next(x for x in value["operations"] if x["id"] == "fs:optional-helper-ipc")
            operation["condition"] = ""
        self.invalid_inventory(erase_condition)
        bundle = gate.EvidenceBundle.read(gate.ROOT, gate.DATA / "release-evidence.json")
        report = gate.evaluate(self.req, [bundle], self.lock["requirements_sha256"], self.survey)
        self.assertEqual(report["conditional_draft_operations"], ["fs:optional-helper-ipc"])
        self.assertEqual(len(report["conditional_draft_cases"]), 4)
        self.assertTrue(set(report["conditional_draft_cases"]) <= set(report["pending_cases"]))
        self.assertEqual(len(report["unknown_contracts"]), 734)
        self.assertFalse(report["release_ready"])

    def test_malformed_cross_reference_targets_are_refused_before_following(self):
        self.invalid_inventory(lambda x: x["profiles"][0].update(required_operations=None))
        self.invalid_inventory(lambda x: x["cases"][0].update(operation=[]))
        self.invalid_inventory(lambda x: x["cases"][0].pop("operation"))
        self.invalid_inventory(lambda x: x["cases"][0].update(profile_candidates="fs-artifact-uri"))

    def test_boolean_inventory_schema_is_not_numeric_version(self):
        self.invalid_inventory(lambda x: x.update(schema=True))


class StatisticsReceiptFixture:
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def retain(self, name, data):
        (self.directory / name).write_bytes(data)
        return {"path": name, "sha256": watch.sha(data)}

    def actor(self, index, argv, stdout, libraries, configuration):
        role = self.profile.roles[index]
        key = self.profile.participants[index]
        start = "/snapshot/" + key
        binary = {"path": key + ".image", "sha256": watch.sha(key.encode())}
        maps = [{"device": [0, 1], "inode": i, "mapped_path": path, "artifact": ref}
                for i, (path, ref) in enumerate([(start, binary)] + [
                    ("/lib/" + path, {"path": path + ".image", "sha256": digest})
                    for path, digest in libraries], 2)]
        dependencies = {entry["artifact"]["path"]: entry["artifact"]["sha256"] for entry in maps[1:]}
        phase = {"binary": binary, "mapped_files": maps, "loaded_files": dependencies}
        out, err = self.retain(key + ".out", stdout), self.retain(key + ".err", b"")
        row = {"name": role, "argv": [start, *argv], "pid": 1 + index,
               "configuration": configuration, "owned_process_group": True, "one_shot": False,
               "diagnostic": False, "exit_code": 0, "ready_images": phase, "pre_stop_images": copy.deepcopy(phase),
               "stdout": out["path"], "stderr": err["path"], "stdout_sha256": out["sha256"], "stderr_sha256": err["sha256"]}
        participant = {"original": "/original/" + key, "snapshot": start, "sha256": binary["sha256"]}
        return row, participant

    def assembly_inputs(self, extra_build_events=(), publication=None, rust_build=None, *, actor_is_test=False):
        profile = self.profile
        directory = self.root / "build" / self.directory.parent.name / profile.direction
        directory.mkdir(parents=True)

        def bind(name, raw):
            path = directory / name
            path.write_bytes(raw)
            return watch_receipt.regular_ref(path)

        host = {"system": "Linux", "machine": "x86_64"}
        c = watch.decode((self.directory / self.run["retained_reference_receipt"]["path"]).read_bytes())
        c["host"] = host
        c["source"] = str(self.root / "official-source")
        for row, participant in (self.rust, self.c):
            tag = row["name"]
            image = b"\x7fELF synthetic " + tag.encode()
            artifact = gate.load_json(rust_build)["binary"] if rust_build and row is self.rust[0] else bind(tag, image)
            participant.update(original=artifact["path"], sha256=artifact["sha256"])
            epoch = row["ready_images"]
            binary = epoch["binary"]
            binary.update(self.retain(binary["path"], image))
            row["pre_stop_images"] = copy.deepcopy(epoch)
        # Each frozen dependency must have a real retained file at its declared digest.
        for epoch in (self.c[0]["ready_images"], self.c[0]["pre_stop_images"]):
            for entry, library in zip(epoch["mapped_files"][1:], c["libraries"]):
                path = entry["artifact"]["path"]
                ref = self.retain(path, path.encode())
                entry["artifact"] = ref
                epoch["loaded_files"][path] = library["sha256"] = ref["sha256"]
        c_bin = self.c[1]
        c["artifacts"][profile.c_artifact] = {
            "path": c_bin["original"], "sha256": c_bin["sha256"],
            "built_path": bind("meson-built-actor", Path(c_bin["original"]).read_bytes())["path"],
        }
        (command,) = c["commands"]
        log = bind("meson.log", b"synthetic compiler log")
        command.update(log=log["path"], log_sha256=log["sha256"])
        c["commands"].append(dict(command, name="meson-setup"))
        c["tool_versions"] = [dict(command, name=name) for name in ("meson-version", "compiler-version")]
        c["default_configurations"] = []
        for library in c["libraries"]:
            library["symlink"] = True
        version = watch.GIT_TAG.removeprefix("v")
        if publication is not None:
            release, source, inputs = publication
            version = release.version
            upstream = watch_receipt.published_source.source_state(source, inputs)
            c.update(kind=watch.PUBLISHED_BUILD, build=str(source.parent.parent / "build"),
                     source=str(source), published_inputs=inputs, upstream=upstream,
                     published_verifier_sha256=self.input_map["tools/reference/published_source.py"])
            c["commands"][1]["argv"] = ["meson", "setup", c["build"], c["source"]]
            self.run.update(upstream=upstream, reference_build_kind=c["kind"])
        c["generated_config"] = bind("gnunet_private_config.h", f'#define PACKAGE_VERSION "{version}"\n'.encode())
        self.run["retained_reference_receipt"] = self.retain("reference-build.json", json.dumps(c).encode())
        if rust_build is not None:
            return rust_build
        target = "x86_64-unknown-linux-gnu"
        rust_bin = self.rust[1]
        manifest = gate.ROOT / "apps" / profile.package / "Cargo.toml"
        statistics_host = gate.ROOT / "adapters/statistics-std"
        cargo_log = bind("cargo.jsonl", b"\n".join(json.dumps(row).encode() for row in [
            *extra_build_events,
            {"reason": "compiler-artifact", "manifest_path": str(statistics_host / "Cargo.toml"),
             "target": {"kind": ["lib"], "src_path": str(statistics_host / "src/lib.rs")}},
            {"reason": "compiler-artifact", "fresh": False, "profile": {"test": actor_is_test}, "executable": rust_bin["original"],
             "manifest_path": str(manifest),
             "target": {"name": profile.program, "kind": ["bin"],
                        "src_path": str(manifest.parent / profile.source)}},
            {"reason": "build-finished", "success": True},
        ]))
        rust = {
            "schema": watch.BUILD_SCHEMA, "kind": watch.BUILD_KIND, "host": host, "exit_code": 0,
            "source_inputs": self.input_map,
            "argv": ["cargo", "build", "--offline", "--locked", "--package", profile.package,
                     "--bin", profile.program, "--target", target],
            "binary": {"path": rust_bin["original"], "sha256": rust_bin["sha256"]},
            "lockfile": {"path": str(gate.ROOT / "Cargo.lock"), "sha256": self.input_map["Cargo.lock"]},
            "cargo_log": cargo_log, "cargo_stderr": bind("cargo.err", b""),
            "compiler": bind("rustc.txt", f"host: {target}\nrelease: synthetic\ncommit-hash: synthetic\n".encode()),
        }
        if profile.feature:
            rust["argv"].extend(("--no-default-features", "--features", profile.feature))
        return Path(bind("rust-build.json", json.dumps(rust).encode())["path"])


class StatisticsWatchControls(StatisticsReceiptFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.slots = watch_receipt.ReviewedWatch.load_slots(tuple(watch.PROFILES))
        self.prepare_run(watch.FORWARD)

    def prepare_run(self, profile, origin="git"):
        self.profile = profile
        self.directory = self.root / "run" / origin / profile.direction
        self.directory.mkdir(parents=True)
        self.slot = self.slots[profile.direction]
        self.input_map = self.slot.implementation_inputs()
        self.configuration = self.retain("watch-initial.conf", b"""[statistics]
UNIXPATH = /private/run/watch.sock
DATABASE = /private/run/watch.dat
HOSTNAME = localhost
PORT = 0
START_ON_DEMAND = NO
UNIX_MATCH_UID = YES
DISABLE_SOCKET_FORWARDING = YES
""")
        self.fixture = self.retain("watch-initial-input.dat",
                                   b"\x00\x27\x00\xa8\x00\x00\x00\x02" + (55).to_bytes(8, "big")
                                   + b"rust-c-interop\x00counter\x00")
        common = ["-c", "/private/run/watch.conf", "-L", "ERROR"]
        forward = profile == watch.FORWARD
        libs = [("libgnunetutil.so.1", "3" * 64)]
        if forward:
            libs.append(("libgnunetstatistics.so.1", "4" * 64))
        ready = b"READY statistics persistence=official-set-snapshot\n" if forward else b""
        service = self.actor(0, common, ready, [] if forward else libs, self.configuration)
        watcher_argv = common + ["-q", "-s", "rust-c-interop", "-n", "counter", "-w"]
        self.client = self.actor(1, watcher_argv, b"55\r\n", libs if forward else [], self.configuration)
        self.rust, self.c = (service, self.client) if forward else (self.client, service)
        rows, participants = zip(service, self.client)
        participants = dict(zip(profile.participants, participants))
        upstream = {"revision": gate.REVISION, "tag": watch.GIT_TAG, "tracked_sources_clean": True}
        c = {"kind": watch.GIT_BUILD, "status": "passed", "source_unchanged": True,
             "builder_sha256": self.input_map["tools/reference/build_reference.py"],
             "reference_policy_sha256": self.input_map["spec/gnunet/compatibility-policy.json"],
             "upstream": upstream, "artifacts": {},
             "commands": [{"name": "meson-build", "argv": ["meson", "compile", "gnunet-statistics",
                                                             "gnunet-service-statistics"], "exit_code": 0}],
             "generated_config": {"sha256": "5" * 64}, "libraries": [
                 {"path": "/c/lib/" + path, "sha256": digest} for path, digest in libs]}
        frozen_build = self.retain("reference-build.json", json.dumps(c).encode())
        self.run = {"schema": 1, "kind": "official-c-statistics-daemon-ipc", "selected_profile": "watch-initial-only",
                    "watch_direction": profile.direction, "full_c_statistics_daemon": not forward,
                    "status": "passed", "cleanup_errors": [], "owned_processes_reaped": True, "owned_runtime_removed": True,
                    "diagnostics": {"commands": []}, "owned_runtime": "/private/run", "upstream": upstream,
                    "reference_build_kind": c["kind"],
                    "input_fingerprints": {"source_files": [{"path": path, "sha256": digest}
                                           for path, digest in self.input_map.items()], "spec_files": []},
                    "commands": list(rows), "participants": participants, "persistent_dumps": [self.fixture],
                    "retained_reference_receipt": frozen_build,
                    "configurations": {"/private/run/watch.conf": self.configuration},
                    "linux_image_capture": {"status": "matched-long-lived-actors",
                                            "matched_long_lived": [row["stdout"] for row in rows],
                                            "unobserved_one_shot": [], "excluded_diagnostic": [], "failures": []}}
        self.run.update(dict.fromkeys(("source_unchanged", "reference_unchanged", "reference_receipt_unchanged",
            "reference_runtime_inputs_unchanged", "configurations_unchanged", "participants_unchanged",
            "persistent_dumps_unchanged"), True))

    def test_pass_labels_do_not_cover_missing_or_drifted_actor_images(self):
        build = self.assembly_inputs()
        self.client[0]["pre_stop_images"] = {"unavailable": "owner exited early"}
        with self.assertRaisesRegex(ValueError, "missing live actor images"):
            self.assemble(build, self.root / "bundle")

    def test_pass_labels_do_not_cover_incorrect_watch_output(self):
        build = self.assembly_inputs()
        different = self.retain("different-value.out", b"56\r\n")
        self.client[0].update(stdout=different["path"], stdout_sha256=different["sha256"])
        self.run["linux_image_capture"]["matched_long_lived"][1] = different["path"]
        with self.assertRaisesRegex(ValueError, "expected one WATCH value"):
            self.assemble(build, self.root / "bundle")

    def capture(self, build):
        self.retain("result.json", json.dumps(self.run).encode())
        return watch_receipt.Capture(self.profile.direction, self.directory / "result.json", build)

    def assemble_captures(self, output, captures, git=True):
        with patch.object(gate, "tracked_inputs", return_value=self.slot.reference_inputs), \
                patch.object(watch_receipt.ReviewedWatch, "load_slots", return_value=self.slots):
            source = self.root / "official-source" if git else None
            return watch_receipt.assemble(self.root, source, output, captures)

    def assemble(self, build, output):
        return self.assemble_captures(output, [self.capture(build)])

    def test_one_git_receipt_resolves_only_its_reference_and_direction(self):
        build = self.assembly_inputs()
        output = self.root / "bundle"
        self.assemble(build, output)
        with self.assertRaises(FileExistsError):
            self.assemble(build, output)
        req, survey, _, lock = gate.read_requirements()
        report = gate.evaluate(req, [gate.EvidenceBundle.read(output)], lock["requirements_sha256"], survey)
        self.assertEqual(report["integrity_checked_receipts"], 1)
        pending = [slot for slot in report["pending_evidence_slots"] if slot["case"] == watch.FORWARD.case]
        self.assertEqual([slot["published_release"] for slot in pending], [gate.published_target().version])
        self.assertIn(watch.REVERSE.case, report["pending_cases"])
        self.assertIn("startup.service-activation:case:1", report["pending_cases"])
        self.assertIn("registry:STATISTICS_WATCH", report["unknown_contracts"])
        with self.assertRaises(gate.Invalid):
            gate.require_release(report)

    @contextmanager
    def publication_fixture(self):
        release = gate.published_target()
        output = self.root / "signed-build"
        source = output / "source" / release.directory
        source.mkdir(parents=True)
        (source / ".version").write_text(release.version + "\n")
        assets = output / "publication"
        assets.mkdir()
        archive = assets / (release.directory + ".tar.gz")
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(source, arcname=release.directory)
        signature, key, log = assets / (archive.name + ".sig"), assets / "release-key.asc", assets / "signature.log"
        signature.write_bytes(b"synthetic detached signature")
        key.write_bytes(b"synthetic public key")
        signer = release.signer_fingerprint
        log.write_text(f"[GNUPG:] VALIDSIG {signer} 2026-08-20 1787226216 0 4 0 1 10 00 {signer}\n")
        inputs = {name: watch_receipt.regular_ref(path) for name, path in
                  zip(gate.PUBLICATION_FILES, (archive, signature, key, log))}
        release = replace(release, archive_sha256=inputs["archive"]["sha256"],
                          signature_sha256=inputs["signature"]["sha256"])
        data = self.root / "review-data"
        data.mkdir()
        shutil.copytree(gate.DATA / "semantic", data / "semantic")
        catalog = gate.load_json(gate.DATA / gate.REVIEW_CATALOG_NAME)
        catalog["published_reference"] = release.identity()
        catalog_path = data / gate.REVIEW_CATALOG_NAME
        catalog_path.write_text(json.dumps(catalog))
        slots = {key: replace(slot, published_reference=release.identity()) for key, slot in self.slots.items()}
        with patch.object(gate, "REVIEW_CATALOG_SHA256", gate.sha(catalog_path)), \
                patch.object(gate, "published_target", return_value=release), \
                patch.object(watch_receipt.published_source, "published_target", return_value=release), \
                patch.object(self, "slots", slots):
            yield (release, source, inputs), data

    def evaluate_bundle(self, index, data=gate.DATA):
        req, survey, _, lock = gate.read_requirements()
        bundle = gate.EvidenceBundle.read(index.parent, index)
        return gate.evaluate(req, [bundle], lock["requirements_sha256"], survey, data)

    def test_two_rust_builds_cover_four_independent_reference_slots(self):
        git_forward = self.capture(self.assembly_inputs())
        self.prepare_run(watch.REVERSE)
        git_reverse = self.capture(self.assembly_inputs())
        output = self.root / "bundle"
        with self.publication_fixture() as (publication, data):
            captures = [git_forward, git_reverse]
            for git_capture in (git_forward, git_reverse):
                self.prepare_run(watch.PROFILES[git_capture.direction], "published")
                captures.append(self.capture(self.assembly_inputs(publication=publication, rust_build=git_capture.rust_build)))
            index = self.assemble_captures(output, captures)
            report = self.evaluate_bundle(index, data)
        self.assertEqual(report["integrity_checked_receipts"], 4)
        self.assertNotIn(watch.FORWARD.case, report["pending_cases"])
        self.assertNotIn(watch.REVERSE.case, report["pending_cases"])
        self.assertFalse(report["release_ready"])

    def test_signed_observation_cannot_fill_git_slot_even_with_rehashed_receipt(self):
        with self.publication_fixture() as (publication, data):
            self.prepare_run(watch.FORWARD, "published")
            capture = self.capture(self.assembly_inputs(publication=publication))
            output = self.root / "bundle"
            index = self.assemble_captures(output, [capture], git=False)
            report = self.evaluate_bundle(index, data)
            pending = [slot for slot in report["pending_evidence_slots"] if slot["case"] == watch.FORWARD.case]
            self.assertEqual(report["integrity_checked_receipts"], 1)
            self.assertTrue(len(pending) == 1 and "published_release" not in pending[0])
            manifest = gate.load_json(index)
            record = output / manifest["records"][0]["path"]
            receipt = gate.load_json(record)
            receipt.pop("published_reference")
            review = output / "relabeled-review.json"
            review.write_text(json.dumps(self.slot.binding()))
            receipt.update(schema=1, reference_revision=gate.REVISION, reference_inputs=self.slot.reference_inputs,
                           review=watch_receipt.regular_ref(review, output))
            record.write_text(json.dumps(receipt))
            manifest["records"] = [watch_receipt.regular_ref(record, output)]
            index.write_text(json.dumps(manifest))
            with self.assertRaises(subprocess.CalledProcessError) as rejected:
                self.evaluate_bundle(index, data)
            self.assertIn(b"wrong pinned Git C build", rejected.exception.stderr)

    def test_signed_c_record_cannot_substitute_a_git_generated_configuration(self):
        with self.publication_fixture() as (publication, _):
            self.prepare_run(watch.FORWARD, "published")
            rust_build = self.assembly_inputs(publication=publication)
            record_name = self.run["retained_reference_receipt"]["path"]
            c = gate.load_json(self.directory / record_name)
            header = Path(c["generated_config"]["path"])
            header.write_text(f'#define PACKAGE_VERSION "{watch.GIT_TAG.removeprefix("v")}"\n')
            c["generated_config"] = watch_receipt.regular_ref(header)
            self.run["retained_reference_receipt"] = self.retain(record_name, json.dumps(c).encode())
            capture = self.capture(rust_build)
            with self.assertRaisesRegex(ValueError, "configuration has the wrong reference version"):
                self.assemble_captures(self.root / "bundle", [capture], git=False)

    def test_reverse_case_rejects_a_forward_capture(self):
        capture = self.capture(self.assembly_inputs())
        claimed_reverse = watch_receipt.Capture(watch.REVERSE.direction, capture.run, capture.rust_build)
        with self.assertRaisesRegex(ValueError, "successful Linux WATCH run for this direction"):
            self.assemble_captures(self.root / "bundle", [claimed_reverse])

    def test_assembly_refuses_workspace_inputs_outside_reviewed_scope(self):
        build = self.assembly_inputs([{"reason": "compiler-artifact",
            "manifest_path": str(gate.ROOT / "apps/new-dependency/Cargo.toml"),
            "target": {"src_path": str(gate.ROOT / "apps/new-dependency/src/lib.rs")},
        }])
        with self.assertRaisesRegex(ValueError, "outside the reviewed profile"):
            self.assemble(build, self.root / "bundle")

    def test_previous_source_scope_cannot_reuse_a_valid_actor(self):
        build = self.assembly_inputs()
        record = gate.load_json(build)
        digest = record["source_inputs"].pop("adapters/statistics-std/Cargo.toml")
        record["source_inputs"]["adapters/ipc-unix/Cargo.toml"] = digest
        build.write_text(json.dumps(record), encoding="utf-8")
        output = self.root / "bundle"
        with self.assertRaisesRegex(ValueError, "matching current native Rust build"):
            self.assemble(build, output)
        self.assertFalse(output.exists())

    def test_test_harness_cannot_stand_in_for_a_production_actor(self):
        build = self.assembly_inputs(actor_is_test=True)
        with self.assertRaisesRegex(ValueError, "wrong Rust actor build target"):
            self.assemble(build, self.root / "bundle")

    def test_assembly_refuses_a_changed_live_dependency_without_output(self):
        build = self.assembly_inputs()
        ready = self.client[0]["ready_images"]
        path = next(iter(ready["loaded_files"]))
        (self.directory / path).write_bytes(b"mutated mapped file")
        output = self.root / "bundle"
        with self.assertRaisesRegex(gate.Invalid, "digest mismatch"):
            self.assemble(build, output)
        self.assertFalse(output.exists())


class StatisticsPersistenceControls(StatisticsReceiptFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.slots = persistence_receipt.ReviewedPersistence.load_slots()

    def prepare(self, direction="C-to-Rust"):
        self.slot = self.slots[direction]
        self.directory = self.root / "run" / "git" / direction
        self.directory.mkdir(parents=True)
        roles = persistence.DIRECTIONS[direction]
        actors = tuple(persistence.ACTORS[role] for role in roles)
        self.profile = SimpleNamespace(direction=direction, roles=roles, participants=actors, feature=None,
                                       package="gnunet-service-statistics", program="gnunet-service-statistics",
                                       source="src/main.rs", c_artifact="service")
        inputs = self.slot.implementation_inputs()
        self.input_map = self.slots_build_sources(inputs)
        configurations, created = {}, {}
        runtime = "/private/run"
        uid = 1000
        for index, phase in enumerate(("writer", "reader")):
            path = f"{runtime}/{phase}.conf"
            configurations[path] = self.retain(f"{phase}.conf", f"""[PATHS]
GNUNET_RUNTIME_DIR = {runtime}
GNUNET_DATA_HOME = {runtime}
GNUNET_CACHE_HOME = {runtime}
GNUNET_CONFIG_HOME = {runtime}
[statistics]
UNIXPATH = {runtime}/{phase}.sock
DATABASE = {runtime}/{phase}.dat
HOSTNAME = localhost
PORT = 0
START_ON_DEMAND = NO
UNIX_MATCH_UID = YES
UNIX_MATCH_GID = NO
ACCEPT_FROM = 127.0.0.1;
ACCEPT_FROM6 = ::1;
DISABLE_SOCKET_FORWARDING = YES
""".encode())
            is_c = actors[index] == "c_service"
            created[actors[index]] = self.actor(
                index, ["-c", path, "-L", "ERROR"],
                b"" if is_c else b"READY statistics persistence=official-set-snapshot\n",
                [("libgnunetutil.so.1", "3" * 64)] if is_c else [], configurations[path])
            created[actors[index]][0]["stop_signal"] = "SIGTERM"
        self.c, self.rust = created["c_service"], created["rust_service"]
        commands = [created[actor][0] for actor in actors]
        upstream = {"revision": gate.REVISION, "tag": watch.GIT_TAG, "tracked_sources_clean": True}
        c = {"kind": watch.GIT_BUILD, "status": "passed", "source_unchanged": True, "upstream": upstream,
             "builder_sha256": inputs["tools/reference/build_reference.py"],
             "reference_policy_sha256": inputs["spec/gnunet/compatibility-policy.json"],
             "artifacts": {}, "commands": [{"name": "meson-build", "argv": ["meson", "compile",
                                                                         "gnunet-service-statistics"], "exit_code": 0}],
             "libraries": [{"path": "/c/lib/libgnunetutil.so.1", "sha256": "3" * 64}]}

        def frame(kind, payload=b""):
            return struct.pack("!HH", len(payload) + 4, kind) + payload

        def exchange(request, *replies):
            return {"sent": request.hex(), "received": [reply.hex() for reply in replies]}

        counter = b"storage-interop\0persistent\0"
        transient = b"storage-interop\0transient\0"
        stored = 0x0102030405060708
        saved = frame(168, struct.pack("!IQ", 2, stored) + counter)
        set_transient = frame(168, struct.pack("!IQ", 0, 99) + transient)
        end = frame(171)
        persistent_value = frame(170, struct.pack("!IQ", 0x80000007, stored) + counter)
        self.transient_value = frame(170, struct.pack("!IQ", 8, 99) + transient)
        read_value = exchange(frame(169, counter), persistent_value, end)
        close = exchange(frame(174), frame(175))
        dump, loaded = (self.retain(name, saved) for name in ("written.dat", "imported.dat"))
        self.run = {"schema": 1, "kind": "official-c-statistics-daemon-ipc", "status": "passed",
                    "selected_profile": "storage-interchange", "storage_direction": direction,
                    "full_c_statistics_daemon": True, "cleanup_errors": [], "diagnostics": {"commands": []},
                    "owned_runtime": runtime, "owned_processes_reaped": True, "owned_runtime_removed": True,
                    "upstream": upstream, "reference_build_kind": c["kind"],
                    "retained_reference_receipt": self.retain("reference-build.json", json.dumps(c).encode()),
                    "input_fingerprints": {"source_files": [{"path": path, "sha256": digest}
                                                           for path, digest in inputs.items()], "spec_files": []},
                    "commands": commands, "participants": {actor: created[actor][1] for actor in actors},
                    "persistent_dumps": [dump, loaded], "configurations": configurations,
                    "linux_image_capture": {"status": "matched-long-lived-actors",
                                            "matched_long_lived": [row["stdout"] for row in commands],
                                            "unobserved_one_shot": [], "excluded_diagnostic": [], "failures": []},
                    "storage": {"uid": uid, "database_before_start": {
                        "writer": {"path": runtime + "/writer.dat", "state": "absent"},
                        "reader": {"path": runtime + "/reader.dat", "artifact": loaded},
                    }, "wire": {
                        "writer": {"peer": {"pid": commands[0]["pid"], "uid": uid}, "socket": runtime + "/writer.sock",
                                   "exchanges": [exchange(saved + set_transient), copy.deepcopy(read_value),
                                                 exchange(frame(169, transient), self.transient_value, end),
                                                 copy.deepcopy(close)]},
                        "reader": {"peer": {"pid": commands[1]["pid"], "uid": uid}, "socket": runtime + "/reader.sock",
                                   "exchanges": [read_value, exchange(frame(169, transient), end), close]},
                    }}}
        self.run.update(dict.fromkeys(("source_unchanged", "reference_unchanged", "reference_receipt_unchanged",
            "reference_runtime_inputs_unchanged", "configurations_unchanged", "participants_unchanged",
            "persistent_dumps_unchanged"), True))
        return self.assembly_inputs()

    def slots_build_sources(self, inputs):
        sources = self.slots["C-to-Rust"].profile["implementation_inputs"]
        watch_sources = watch_receipt.ReviewedWatch.load("C-to-Rust").profile["implementation_inputs"]
        self.assertEqual(set(sources["files"]) - persistence.CAPTURE_INPUTS, set(watch_sources["files"]))
        self.assertEqual(sources["directories"], watch_sources["directories"])
        return persistence.build_sources(inputs)

    def assemble(self, build, output):
        self.retain("result.json", json.dumps(self.run).encode())
        with patch.object(gate, "tracked_inputs", return_value=self.slot.reference_inputs), \
                patch.object(persistence_receipt.ReviewedPersistence, "load_slots", return_value=self.slots):
            return persistence_receipt.assemble(self.root, self.root / "official-source", build,
                                                [self.directory / "result.json"], output)

    def test_each_direction_resolves_only_its_observed_git_slot(self):
        req, survey, _, lock = gate.read_requirements()
        for direction in self.slots:
            with self.subTest(direction=direction):
                build = self.prepare(direction)
                output = self.root / ("bundle-" + direction)
                self.assemble(build, output)
                result = gate.evaluate(req, [gate.EvidenceBundle.read(output)], lock["requirements_sha256"], survey)
                self.assertEqual(result["integrity_checked_receipts"], 1)
                pending = [slot for slot in result["pending_evidence_slots"] if slot["profile"] == persistence.PROFILE]
                expected = {(name, origin) for name in self.slots for origin in (None, gate.published_target().version)}
                self.assertEqual({(item["direction"], item.get("published_release")) for item in pending},
                                 expected - {(direction, None)})

    def test_rehashed_wrong_import_bytes_are_rejected(self):
        build = self.prepare()
        original = self.run["storage"]["database_before_start"]["reader"]
        changed = self.retain(original["artifact"]["path"], b"different reader database")
        original["artifact"] = self.run["persistent_dumps"][1] = changed
        with self.assertRaisesRegex(ValueError, "not the writer's graceful-shutdown SET dump"):
            self.assemble(build, self.root / "bundle")

    def test_wrong_wire_peer_or_values_are_rejected(self):
        build = self.prepare()
        wire = self.run["storage"]["wire"]
        mutations = (
            ("other daemon PID", "does not identify the configured daemon",
             lambda row: row["peer"].update(pid=wire["writer"]["peer"]["pid"])),
            ("different UID", "does not identify the configured daemon",
             lambda row: row["peer"].update(uid=row["peer"]["uid"] + 1)),
            ("missing persistence marker", "wrong STATISTICS value or persistence marker",
             lambda row: row["exchanges"][0]["received"].__setitem__(
                 0, row["exchanges"][0]["received"][0][:8] + "00000007" + row["exchanges"][0]["received"][0][16:])),
            ("transient restored", "wrong STATISTICS request or reply count",
             lambda row: row["exchanges"][1]["received"].insert(0, self.transient_value.hex())),
        )
        reader = copy.deepcopy(wire["reader"])
        for description, error, mutate in mutations:
            with self.subTest(description=description):
                wire["reader"] = copy.deepcopy(reader)
                mutate(wire["reader"])
                with self.assertRaisesRegex(ValueError, error):
                    self.assemble(build, self.root / "bundle")

    def test_other_direction_cannot_reuse_the_same_daemon_order(self):
        build = self.prepare()
        self.run["storage_direction"] = "Rust-to-C"
        with self.assertRaisesRegex(ValueError, "wrong persistence daemon order"):
            self.assemble(build, self.root / "bundle")


if __name__ == "__main__":
    unittest.main()
