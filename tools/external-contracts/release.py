#!/usr/bin/env python3
"""External release migration gate. Unknown contracts block release, not C helpers."""
import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import subprocess
import copy
import sys

from semantic import source_ref, unique_strings, validate_inventory

from scan import FOUNDATIONS, REVISION, SUBSYSTEMS
from verify import DATA, ROOT, Invalid, LOCK_SHA256, indexed, need, read_data, validate

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from reference.policy import published_target

# Review pin, not a regeneratable implementation-status cache. New semantics
# require an explicit additive delta review and pin change, preserving the floor.
STAGE1_LOCK_SHA256 = "4383f92e780fe2cbeece121429691bde7957d61ee7181b0a03adc156d2b46f4a"
RELEASE_LOCK_SHA256 = "ea677c0f0557e108908b8e5bf0506230eb59c43e3fd8babc54c679f4614d4af8"
# Only a repository review can pin a catalog. Evidence cannot select it.
REVIEW_CATALOG_SHA256 = "258b6af10db19fbec3263a2106826d16b3cb4cadcf45e40d9d27d3408816d49a"
REVIEW_CATALOG_NAME = "release-review-catalog.json"
DIRECTIONS = {"C-to-Rust", "Rust-to-C", "mixed", "negative", "recovery", "artifact", "oracle"}
SLOT_FIELDS = ("profile", "direction", "adapter")
PUBLICATION_FILES = ("archive", "signature", "signing_key", "verification")
GENERATED_DIRS = {"target", ".git", "__pycache__"}
EVIDENCE_INDEX = "spec/gnunet/external/release-evidence.json"
VERIFICATION_ERRORS = (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError)


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def shape(value, keys, label):
    need(isinstance(value, dict) and set(value) == set(keys), "invalid fields: " + label)


def string(value, label):
    need(isinstance(value, str) and value.strip() == value and bool(value), "invalid string: " + label)


def digest(value):
    need(isinstance(value, str) and len(value) == 64 and all(x in "0123456789abcdef" for x in value), "invalid digest")


def relative(value):
    string(value, "path")
    p = Path(value)
    need(not p.anchor and "\\" not in value and ".." not in p.parts
         and p.as_posix() == value and value != ".", "unsafe input path")
    return p


def unaliased_path(root, name):
    root = Path(root).resolve()
    current = root
    for part in relative(name).parts:
        current = current / part
        need(not current.is_symlink(), "aliased file: " + name)
    return current


def regular(root, name):
    """No symlink (including directory aliases), escape or missing file."""
    current = unaliased_path(root, name)
    need(current.is_file() and current.resolve().is_relative_to(Path(root).resolve()),
         "missing/nonregular file: " + name)
    return current


def file_ref(root, ref):
    shape(ref, ("path", "sha256"), "file reference")
    digest(ref["sha256"])
    p = regular(root, ref["path"])
    need(sha(p) == ref["sha256"], "artifact/source digest mismatch: " + ref["path"])
    return p


def slot_key(case, slot):
    return case["id"], slot["profile"], slot["direction"], slot.get("published_release")


def pinned_bytes(root, ref):
    """Hash and consume the same bytes for structured inputs and adapter code."""
    shape(ref, ("path", "sha256"), "file reference")
    digest(ref["sha256"])
    path = regular(root, ref["path"])
    raw = path.read_bytes()
    need(hashlib.sha256(raw).hexdigest() == ref["sha256"], "artifact/source digest mismatch: " + ref["path"])
    return path, raw


def decode_json(text):
    # json.loads silently overwrites duplicate keys by default. Authority and
    # digest fields must never be replaced by a second spelling in the same file.
    def pairs(rows):
        result = {}
        for key, value in rows:
            need(key not in result, "duplicate JSON key: " + key)
            result[key] = value
        return result
    return json.loads(text, object_pairs_hook=pairs)


def load_json(path):
    return decode_json(Path(path).read_text())


@dataclass(frozen=True)
class EvidenceBundle:
    """An index snapshot and the root that owns every file it references."""

    root: Path
    index_path: Path
    index_bytes: bytes

    @classmethod
    def read(cls, root, index_path=None):
        root = Path(root).resolve()
        path = regular(root, "index.json") if index_path is None else Path(index_path)
        return cls(root, path, path.read_bytes())

    def records(self, requirements_sha):
        index = decode_json(self.index_bytes)
        shape(index, ("schema", "kind", "requirements_sha256", "records"), f"evidence index {self.index_path}")
        need(type(index["schema"]) is int and index["schema"] == 1
             and index["kind"] == "external-release-evidence-index"
             and index["requirements_sha256"] == requirements_sha,
             f"evidence for different requirements/version: {self.index_path}")
        need(isinstance(index["records"], list), f"invalid evidence records: {self.index_path}")
        return index["records"]

    def verify_unchanged(self):
        need(self.index_path.read_bytes() == self.index_bytes,
             f"evidence index changed during release verification: {self.index_path}")


def validate_input_scope(scope):
    shape(scope, ("files", "directories"), "profile inputs")
    for key in ("files", "directories"):
        need(isinstance(scope[key], list), "invalid profile input " + key)
        for name in scope[key]:
            need(not (set(relative(name).parts) & GENERATED_DIRS), "generated path in profile inputs")
        need(len(scope[key]) == len(set(scope[key])), "duplicate profile input " + key)
    need(scope["files"] or scope["directories"], "empty profile inputs")


def profile_input_paths(root, scope):
    """Read the files selected by a profile, independent of receipt claims."""
    validate_input_scope(scope)
    root = Path(root).resolve()
    names = set(scope["files"])

    def fail(error):
        raise error

    for directory in scope["directories"]:
        base = unaliased_path(root, directory)
        need(base.is_dir(), "missing implementation directory: " + directory)
        members = set()
        for current, dirs, files in os.walk(base, onerror=fail):
            dirs[:] = sorted(name for name in dirs if name not in GENERATED_DIRS)
            need(not any((Path(current) / name).is_symlink() for name in dirs),
                 "aliased implementation directory")
            members.update((Path(current) / name).relative_to(root).as_posix() for name in files)
        need(members, "empty implementation directory: " + directory)
        names.update(members)
    need(EVIDENCE_INDEX not in names, "evidence index cannot be a profile input")
    return sorted(names)


def implementation_inputs(root, scope):
    return {name: sha(regular(root, name)) for name in profile_input_paths(root, scope)}


def tracked_inputs(source):
    """Whole tracked path/type/content survey, not compiled-active inference."""
    source = Path(source).resolve()
    def git(*args):
        return subprocess.run(["git", "-C", str(source), *args], check=True, capture_output=True).stdout
    need(git("rev-parse", "HEAD").decode().strip() == REVISION, "reference revision mismatch")
    git("diff", "--exit-code", "--ignore-submodules=none", "HEAD", "--")
    result = {}
    for item in git("ls-tree", "-rz", "--full-tree", "HEAD").split(b"\0"):
        if not item:
            continue
        fields, raw_name = item.split(b"\t", 1)
        mode, _kind, obj = fields.decode().split()
        name = raw_name.decode()
        relative(name)
        p = source / name
        if mode == "160000":
            result[name] = {"kind": "gitlink", "object": obj}
        elif mode == "120000":
            need(p.is_symlink(), "reference alias replaced")
            target = p.readlink().as_posix()
            result[name] = {"kind": "symlink", "target": target, "sha256": hashlib.sha256(target.encode()).hexdigest()}
        else:
            result[name] = {"kind": "file", "sha256": sha(regular(source, name))}
    return result


def read_requirements(data=DATA, historical=False):
    """Canonical stage2 or explicitly selected immutable stage1 history."""
    lock_path = data / "release-lock.json"
    expected = STAGE1_LOCK_SHA256 if historical else RELEASE_LOCK_SHA256
    need(sha(lock_path) == expected, "external release lock changed/downgraded; review an additive old/new delta, never regenerate reduced scope")
    lock = load_json(lock_path)
    common = ("schema", "kind", "reference_revision", "legacy_draft_lock_sha256", "requirements_sha256", "source_index_sha256", "evidence_schema_sha256", "review")
    extra = () if historical else ("predecessor", "semantic_inventories", "semantic_inventory_schema_sha256")
    shape(lock, common + extra, "release lock")
    version = 1 if historical else 2
    need(type(lock["schema"]) is int and lock["schema"] == version and lock["kind"] == "reviewed-external-release-stage" + str(version) + "-lock" and lock["reference_revision"] == REVISION and lock["legacy_draft_lock_sha256"] == LOCK_SHA256, "unknown release lock target")
    result = []
    for name, key in [("release-requirements.json", "requirements_sha256"), ("release-source-index.json", "source_index_sha256"), ("release-evidence.schema.json", "evidence_schema_sha256")]:
        need(sha(data / name) == lock[key], "unreviewed external requirement/schema/source-index change: " + name)
        result.append(load_json(data / name))
    need(result[0]["source_index_sha256"] == lock["source_index_sha256"], "requirements bind a different reference source index")
    need(result[2]["properties"]["requirements_sha256"]["const"] == lock["requirements_sha256"], "evidence schema binds a different requirement revision")
    if not historical:
        need(lock["predecessor"] == {"path": "history/stage1/release-lock.json", "sha256": STAGE1_LOCK_SHA256}, "stage1 predecessor omitted/changed")
        file_ref(data, lock["predecessor"])
        need(sha(data / "semantic-inventory.schema.json") == lock["semantic_inventory_schema_sha256"], "unreviewed semantic inventory schema")
        need(result[0]["semantic_inventories"] == lock["semantic_inventories"], "semantic inventory extension omitted/changed")
        for row in lock["semantic_inventories"]:
            shape(row, ("id", "path", "sha256"), "semantic inventory reference")
            file_ref(data, {"path": row["path"], "sha256": row["sha256"]})
    return (*result, lock)


def semantic_summaries(requirements, survey, data=DATA, reference_source=None):
    if requirements["schema"] == 1:
        return []
    references = indexed(requirements["semantic_inventories"], "semantic inventory reference")
    need(references, "semantic inventory extension omitted")
    result = []
    for row in references.values():
        shape(row, ("id", "path", "sha256"), "semantic inventory reference")
        path = file_ref(data, {"path": row["path"], "sha256": row["sha256"]})
        inventory = load_json(path)
        need(inventory.get("owner") == row["id"], "semantic inventory owner/reference mismatch")
        result.append(validate_inventory(inventory, requirements["registry_assignments"], survey["paths"], REVISION, DIRECTIONS, reference_source))
    return result


def validate_requirements(requirements, survey, schema, legacy, data=DATA, reference_source=None):
    """Preserve the original floor; draft additions never resolve its unknowns."""
    if requirements.get("schema") == 1:
        return validate_stage1_requirements(requirements, survey, schema, legacy)
    need(type(requirements.get("schema")) is int and requirements["schema"] == 2 and requirements.get("kind") == "external-release-requirements-stage2", "unknown release requirement stage")
    past, past_survey, _past_schema, _past_lock = read_requirements(data / "history/stage1", historical=True)
    floor = copy.deepcopy(requirements)
    need(floor.pop("predecessor_requirements_sha256", None) == sha(data / "history/stage1/release-requirements.json"), "stage1 requirement predecessor omitted/changed")
    extensions = floor.pop("semantic_inventories", None)
    lock = load_json(data / "release-lock.json")
    need(sha(data / "release-lock.json") == RELEASE_LOCK_SHA256 and extensions == lock["semantic_inventories"], "unreviewed/omitted semantic inventory extension")
    floor["schema"] = 1
    floor["kind"] = "external-release-requirements-stage1"
    need(floor == past and survey == past_survey, "stage2 changed/dropped the retained stage1 external floor")
    cases = validate_stage1_requirements(floor, survey, schema, legacy)
    summaries = semantic_summaries(requirements, survey, data, reference_source)
    new_cases = [name for row in summaries for name in row["draft_cases"]]
    need(len(new_cases) == len(set(new_cases)) and not set(new_cases) & set(cases), "duplicate legacy/semantic case identity")
    return cases


def validate_stage1_requirements(requirements, survey, schema, legacy):
    discovery, node, coverage, _lock = legacy
    shape(requirements, ("schema", "kind", "reference_revision", "legacy_draft_lock_sha256", "required_subsystems", "required_foundations", "C_helper_mapping_required", "complete_semantic_inventory", "registry_assignments", "reviewed_partial_messages", "reviewed_partial_operations", "reviewed_partial_profiles", "nonregistry_obligations", "unknowns", "case_obligations", "evidence_adapters", "source_index_sha256", "coverage_policy"), "release requirements")
    need(requirements["schema"] == 1 and requirements["kind"] == "external-release-requirements-stage1" and requirements["reference_revision"] == REVISION and requirements["legacy_draft_lock_sha256"] == LOCK_SHA256, "unknown release requirements")
    need(requirements["required_subsystems"] == list(SUBSYSTEMS) and requirements["required_foundations"] == list(FOUNDATIONS) and requirements["C_helper_mapping_required"] is False, "required34+8 scope or Rust-native policy changed")
    need(requirements["registry_assignments"] == [{"id": row["id"], "number": row["number"]} for row in discovery["registry"]], "registry identity or numeric alias omitted")
    for field, rows in [("reviewed_partial_messages", node["messages"]), ("reviewed_partial_operations", node["operations"]), ("reviewed_partial_profiles", node["profiles"]), ("nonregistry_obligations", coverage["nonregistry_obligations"])]:
        need(requirements[field] == rows, "reviewed external requirement lost/rewritten: " + field)
    need(requirements["coverage_policy"] == {"lexical_candidates_are_semantics": False, "numeric_alias_deduplication_allowed": False, "unknowns_may_be_waived_by_evidence": False, "implementation_status_changes_requirements": False, "legacy_helper_catalog_is_release_prerequisite": False}, "unsafe release policy")
    unknown = indexed(requirements["unknowns"], "unknown review task")
    floor = {"owner:" + x for x in SUBSYSTEMS + FOUNDATIONS}
    floor.update("registry:" + x["id"] for x in discovery["registry"])
    floor.update("nonregistry:" + x["id"] for x in coverage["nonregistry_obligations"])
    floor.update("survey:" + x for x in ("generated-non-C", "build-platform-variants", "third-party-negotiation", "artifact-domains", "profile-case-directions", "submodules-docs", "evidence-adapters"))
    need(set(unknown) == floor and requirements["complete_semantic_inventory"] is False, "unreviewed completeness or missing unknown capability")
    for row in unknown.values():
        shape(row, ("id", "status", "reason"), "unknown")
        need(row["status"] == "unknown", "unknown semantic inventory cannot be marked complete by result data")
        string(row["reason"], "unknown reason")
    cases = indexed(requirements["case_obligations"], "external case")
    expected = []
    for op in node["operations"]:
        for i, case in enumerate(op["required_cases"], 1):
            expected.append({"id": op["id"] + ":case:" + str(i), "operation": op["id"], "contract": case, "profile_direction_review": "pending", "evidence_slots": []})
    need(requirements["case_obligations"] == expected, "external state/failure case/profile obligation changed without review")
    # Stage1 intentionally registers no semantic verifier. A future reviewed
    # requirement delta can register source-pinned adapters, not unchecked JSON
    # status labels or old receipt hashes relabeled to a new implementation.
    need(requirements["evidence_adapters"] == [], "unreviewed evidence adapter")
    shape(survey, ("schema", "kind", "reference_revision", "paths", "compiled_active", "external_semantics_complete", "submodule_contents_reviewed"), "source survey")
    need(survey["schema"] == 1 and survey["kind"] == "reference-tracked-survey-inputs" and survey["reference_revision"] == REVISION and survey["compiled_active"] is False and survey["external_semantics_complete"] is False and survey["submodule_contents_reviewed"] is False, "source survey falsely claims semantic/build activation")
    need(len(survey["paths"]) == 2193 and all(name in survey["paths"] and survey["paths"][name].get("sha256") == value for name, value in discovery["input_files"].items()), "source survey omitted legacy source bytes")
    need(schema["properties"]["records"]["type"] == "array", "unsupported evidence schema")
    return cases


def reviewed_additions(requirements, survey, drafts, data, reference_source):
    """Review existing obligations or add new ones without rewriting the floor."""
    if requirements["schema"] != 2 or REVIEW_CATALOG_SHA256 is None:
        return None
    _, raw = pinned_bytes(data, {"path": REVIEW_CATALOG_NAME, "sha256": REVIEW_CATALOG_SHA256})
    catalog = decode_json(raw)
    publication = ("published_reference",) if isinstance(catalog, dict) and "published_reference" in catalog else ()
    shared = ("implementation_input_scopes",) if isinstance(catalog, dict) and "implementation_input_scopes" in catalog else ()
    shape(catalog, ("schema", "kind", "stage2_lock_sha256", "reference_revision",
                    "operations", "profiles", "cases", "adapters", "dispositions") + publication + shared, "review catalog")
    need(type(catalog["schema"]) is int and catalog["schema"] == 2
         and catalog["kind"] == "external-release-review-catalog"
         and catalog["stage2_lock_sha256"] == RELEASE_LOCK_SHA256
         and catalog["reference_revision"] == REVISION, "review catalog has a different release baseline")
    published_version = None
    if publication:
        origin = catalog["published_reference"]
        need(origin == published_target().identity(),
             "review catalog does not bind the current signed package")
        published_version = origin["version"]

    operations = indexed(catalog["operations"], "reviewed operation")
    profiles = indexed(catalog["profiles"], "reviewed profile")
    cases = indexed(catalog["cases"], "reviewed case")
    adapters = indexed(catalog["adapters"], "reviewed adapter")
    dispositions = indexed(catalog["dispositions"], "reviewed disposition")
    need(cases or dispositions, "empty review catalog")
    draft_ops, draft_cases, draft_profiles, draft_messages = (
        indexed([row for draft in drafts for row in draft[key].values()], label)
        for key, label in (("operations", "draft operation"), ("cases", "draft case"),
                           ("profiles", "draft profile"), ("registry_classifications", "draft message"))
    )
    retained_ops = indexed(requirements["reviewed_partial_operations"], "retained operation")
    retained_cases = indexed(requirements["case_obligations"], "retained case")
    retained_profiles = indexed(requirements["reviewed_partial_profiles"], "retained profile")
    unknowns = indexed(requirements["unknowns"], "retained review obligation")
    reserved = set(unknowns)
    for rows in (retained_ops, retained_cases, retained_profiles, draft_ops, draft_cases, draft_profiles):
        need(not reserved.intersection(rows), "retained review identities overlap")
        reserved.update(rows)
    for rows, allowed in (
        (operations, draft_ops), (profiles, retained_profiles | draft_profiles),
        (cases, retained_cases | draft_cases), (adapters, {}),
    ):
        need(not (reserved.intersection(rows) - allowed.keys()),
             "review catalog reuses an existing identity")
        reserved.update(rows)

    owners = set(requirements["required_subsystems"] + requirements["required_foundations"])
    for operation in operations.values():
        shape(operation, ("id", "owner", "contract", "source_refs"), "reviewed operation")
        string(operation["id"], "reviewed operation identity")
        string(operation["owner"], "reviewed operation owner")
        string(operation["contract"], "reviewed operation contract")
        need(operation["owner"] in owners, "unknown reviewed operation owner")
        validate_review_sources(operation["source_refs"], survey["paths"], reference_source)
        original = draft_ops.get(operation["id"])
        if original is not None:
            need(all(operation[key] == original[key] for key in ("owner", "contract"))
                 and all(ref in operation["source_refs"] for ref in original["source_refs"]),
                 "review changed the retained semantic operation")

    all_ops = retained_ops | operations
    original_ops = retained_ops | draft_ops
    input_scopes = catalog.pop("implementation_input_scopes", {})
    need(isinstance(input_scopes, dict), "invalid shared implementation input scopes")
    for name, scope in input_scopes.items():
        string(name, "implementation input scope identity")
        validate_input_scope(scope)
    used_scopes = set()
    profile_operations = {}
    for profile in profiles.values():
        shape(profile, ("id", "required_components", "forbidden_data_plane_substitutions",
                        "required_operations", "implementation_inputs"), "reviewed profile")
        string(profile["id"], "reviewed profile identity")
        scope = profile["implementation_inputs"]
        if isinstance(scope, str):
            need(scope in input_scopes, "reviewed profile uses an unknown implementation input scope")
            used_scopes.add(scope)
            # Bind the concrete paths in the receipt review, independent of the catalog spelling.
            profile["implementation_inputs"] = input_scopes[scope]
        else:
            validate_input_scope(scope)
        components = unique_strings(profile["required_components"], "required production components")
        forbidden = profile["forbidden_data_plane_substitutions"]
        need(isinstance(forbidden, list), "invalid forbidden data plane substitutions")
        if forbidden:
            need(not components & unique_strings(forbidden, "forbidden data plane substitutions"),
                 "reviewed profile requires a forbidden data plane substitution")
        names = unique_strings(profile["required_operations"], "reviewed profile operations")
        need(names <= (original_ops.keys() | operations.keys()), "reviewed profile contains a foreign operation")
        previous = retained_profiles.get(profile["id"]) or draft_profiles.get(profile["id"])
        if previous is not None:
            need(set(previous["required_operations"]) <= names
                 and set(previous.get("required_components", ())) <= components
                 and set(previous.get("forbidden_data_plane_substitutions", ())) <= set(forbidden),
                 "review reduced the retained profile")
        profile_operations[profile["id"]] = names
    need(used_scopes == input_scopes.keys(), "unused implementation input scope")

    used_operations = set()
    used_adapters = set()
    used_published_reference = False
    used_profile_operations = {name: set() for name in profiles}
    for case in cases.values():
        shape(case, ("id", "operation", "contract", "evidence_slots"), "reviewed case")
        operation = case["operation"]
        string(case["id"], "reviewed case identity")
        string(operation, "reviewed case operation")
        string(case["contract"], "reviewed case contract")
        need(operation in all_ops and case["id"].startswith(operation + ":case:"),
             "reviewed case has a foreign operation or invalid identity")
        original = retained_cases.get(case["id"]) or draft_cases.get(case["id"])
        if original is not None:
            need(case["operation"] == original["operation"] and case["contract"] == original["contract"],
                 "review changed the retained case contract")
        used_operations.add(operation)
        slots = case["evidence_slots"]
        need(isinstance(slots, list) and slots, "reviewed case lacks evidence slots")
        used_slots = set()
        for slot in slots:
            published = ("published_release",) if isinstance(slot, dict) and "published_release" in slot else ()
            shape(slot, SLOT_FIELDS + published, "reviewed evidence slot")
            for value in slot.values():
                string(value, "reviewed evidence slot value")
            if published:
                need(slot["published_release"] == published_version,
                     "evidence slot selects an unreviewed signed package")
                used_published_reference = True
            profile, direction, adapter = slot["profile"], slot["direction"], slot["adapter"]
            need(operation in profile_operations.get(profile, ()) and direction in DIRECTIONS
                 and adapter in adapters, "reviewed evidence slot has an unrelated profile, direction or adapter")
            if case["id"] in draft_cases:
                need(profile in original["profile_candidates"]
                     and direction in draft_profiles[profile]["candidate_directions"],
                     "reviewed slot is outside the retained draft profile or direction")
            key = slot_key(case, slot)
            need(key not in used_slots, "duplicate reviewed evidence slot")
            used_slots.add(key)
            used_adapters.add(adapter)
            used_profile_operations[profile].add(operation)
    need(operations.keys() <= used_operations and all(used_profile_operations.values())
         and used_adapters == adapters.keys() and used_published_reference == bool(publication),
         "review catalog contains unreachable authority")

    for adapter in adapters.values():
        read_adapter(adapter)

    original_cases = retained_cases | draft_cases
    partial_messages = indexed(requirements["reviewed_partial_messages"], "partial registry review")
    excluded_ops = set()
    for name, review in dispositions.items():
        validate_review_sources(review.get("source_refs"), survey["paths"], reference_source)
        string(review.get("reason"), "disposition reason")
        if review.get("decision") == "boundary-not-selected":
            shape(review, ("id", "decision", "reason", "source_refs"), "boundary disposition")
            need(name in draft_ops and draft_ops[name]["necessity"] == "selected-external-boundary"
                 and name not in all_ops, "required or selected operation cannot be excluded")
            excluded_ops.add(name)
    for name, review in dispositions.items():
        if name in excluded_ops:
            continue
        need(name in unknowns, "disposition has no retained obligation")
        category, subject = name.split(":", 1)
        message = partial_messages.get(subject, {})
        draft_message = draft_messages.get(subject, {})
        retained_message_ops = {op["id"] for op in retained_ops.values() if subject in op["messages"]}
        if review.get("decision") == "reference-only":
            shape(review, ("id", "decision", "reason", "source_refs"), "reference-only disposition")
            need(category == "registry" and not message.get("required") and not retained_message_ops
                 and set(draft_message.get("operations", ())) <= excluded_ops,
                 "required behavior cannot be classified as reference-only")
            continue
        shape(review, ("id", "decision", "reason", "source_refs", "cases"), "case disposition")
        need(review["decision"] == "covered-by-cases", "unknown disposition")
        cited = unique_strings(review["cases"], "reviewed disposition cases")
        need(cited <= cases.keys(), "disposition needs reviewed cases")
        required_ops = set(draft_message.get("operations", ())) if category == "registry" else set()
        if category == "registry":
            required_ops.update(retained_message_ops)
        if category in ("owner", "nonregistry"):
            required_owners = {subject} if category == "owner" else set(next(
                obligation["owners"] for obligation in requirements["nonregistry_obligations"]
                if obligation["id"] == subject
            ))
            required_ops.update(op["id"] for op in original_ops.values() if op["owner"] in required_owners)
            need(any(all_ops[cases[case]["operation"]]["owner"] in required_owners for case in cited),
                 "disposition cases omit the required owner")
        need({case["id"] for case in original_cases.values()
              if case["operation"] in required_ops - excluded_ops} <= cited,
             "disposition omits retained operation cases")
    return catalog


def validate_review_sources(refs, source_index, reference_source):
    need(isinstance(refs, list) and refs, "review lacks original sources")
    for ref in refs:
        source_ref(ref, source_index, reference_source)


def read_adapter(adapter):
    support = ("support",) if isinstance(adapter, dict) and "support" in adapter else ()
    shape(adapter, ("id", "script", "sha256", "review") + support, "adapter")
    string(adapter["id"], "semantic verifier identity")
    string(adapter["review"], "semantic verifier review")
    _, raw = pinned_bytes(ROOT, {"path": adapter["script"], "sha256": adapter["sha256"]})
    if not support:
        return raw, ()
    refs = adapter["support"]
    if isinstance(refs, dict):
        shape(refs, ("path", "sha256"), "adapter support")
        refs = [{**refs, "module": Path(refs["path"]).stem}]
    need(isinstance(refs, list) and refs, "empty/invalid adapter support")
    modules, files = {}, {adapter["script"]}
    for ref in refs:
        shape(ref, ("module", "path", "sha256"), "adapter support")
        name, path = ref["module"], ref["path"]
        string(name, "adapter support module")
        parts = name.split(".")
        module = relative(path)
        need(all(part.isascii() and part.isidentifier() for part in parts)
             and module.parts[-len(parts):] == (*parts[:-1], parts[-1] + ".py")
             and path not in files and name not in modules
             and not any(name.startswith(old + ".") or old.startswith(name + ".") for old in modules),
             "invalid or duplicate semantic verifier support module")
        _, shared = pinned_bytes(ROOT, {"path": path, "sha256": ref["sha256"]})
        modules[name] = shared
        files.add(path)
    return raw, tuple(modules.items())


def adapter_stdin(sources):
    entry, support = sources
    if not support:
        return entry
    # Virtual packages have no search path. Only preloaded, pinned siblings
    # can satisfy a package import in the isolated interpreter.
    return ("import sys\nfrom types import ModuleType\n"
            f"for name, raw in {support!r}:\n"
            "    parts = name.split('.')\n"
            "    for end in range(1, len(parts) + 1):\n"
            "        key = '.'.join(parts[:end])\n"
            "        parent = '.'.join(parts[:end - 1])\n"
            "        module = sys.modules.get(key)\n"
            "        if module is None:\n"
            "            module = sys.modules[key] = ModuleType(key)\n"
            "            module.__package__ = parent\n"
            "            if parent:\n"
            "                setattr(sys.modules[parent], parts[end - 1], module)\n"
            "            if key != name:\n"
            "                module.__path__ = []\n"
            "        elif key == name or getattr(module, '__path__', None) != []:\n"
            "            raise ValueError('adapter support collides with a loaded module: ' + key)\n"
            "    exec(compile(raw, '<adapter support ' + name + '>', 'exec'), module.__dict__)\n"
            f"exec(compile({entry!r}, '<adapter entry>', 'exec'))\n").encode()


def process_files(process):
    return [process["binary"], *(
        {"path": name, "sha256": value} for name, value in process["loaded_files_before"].items()
    )]


def publication_files(receipt):
    reference = receipt.get("published_reference")
    if reference is None:
        return {}
    shape(reference, ("source", "files"), "published reference")
    shape(reference["files"], PUBLICATION_FILES, "published reference files")
    return reference["files"]


def receipt_files(receipt):
    """File closure of a receipt whose structure is known."""
    build = receipt["build"]
    return [*receipt["artifacts"], *build["binaries"], *build["inputs"],
            build["receipt"], receipt["observation"], receipt["review"], *publication_files(receipt).values(),
            *(ref for process in receipt["processes"] for ref in process_files(process))]


def _expected_process_exit(receipt, role):
    # The official native UDP daemon returns GNUNET_OK (1) after a graceful stop.
    # The reviewed adapter still proves the original wait status and shutdown.
    if (role == "c-communicator"
            and receipt["requirement"] == "communicator.udp:case:1"
            and receipt["adapter"] == "peer-udp-linux"
            and receipt["profile"] in ("udp-private-linux-ipv4-peer", "udp-private-linux-ipv6-peer")
            and receipt["direction"] in ("C-to-Rust", "Rust-to-C")):
        return 1
    return 0


def verify_receipt_artifacts(receipt, evidence_root):
    """Validate referenced bytes and lifecycle independently of review authority."""
    shape(receipt["build"], ("profile", "argv", "toolchain", "binaries", "inputs", "receipt"), "build provenance")
    string(receipt["build"]["profile"], "build profile")
    need(isinstance(receipt["build"]["argv"], list) and receipt["build"]["argv"] and all(isinstance(x, str) for x in receipt["build"]["argv"]), "missing build argv")
    need(isinstance(receipt["build"]["toolchain"], dict) and receipt["build"]["toolchain"], "missing actual compiler/toolchain")
    need(isinstance(receipt["build"]["binaries"], list), "invalid build binaries")
    need(receipt["build"]["binaries"], "missing actual built binaries")
    built_digests = set()
    for binary in receipt["build"]["binaries"]:
        file_ref(evidence_root, binary)
        built_digests.add(binary["sha256"])
    need(isinstance(receipt["build"]["inputs"], list) and receipt["build"]["inputs"], "missing configured/generated/dependency build inputs")
    for build_input in receipt["build"]["inputs"]:
        file_ref(evidence_root, build_input)
    file_ref(evidence_root, receipt["build"]["receipt"])
    artifacts = receipt["artifacts"]
    need(isinstance(artifacts, list) and artifacts and len({x["path"] for x in artifacts}) == len(artifacts), "duplicate/missing raw artifacts")
    for artifact in artifacts:
        file_ref(evidence_root, artifact)
    file_ref(evidence_root, receipt["observation"])
    file_ref(evidence_root, receipt["review"])
    for reference in publication_files(receipt).values():
        file_ref(evidence_root, reference)
    roles = []
    need(isinstance(receipt["processes"], list) and receipt["processes"], "missing process lifecycle observations")
    for process in receipt["processes"]:
        shape(process, ("role", "argv", "binary", "binary_before", "binary_after", "exit_code", "termination", "loaded_files_before", "loaded_files_after"), "process")
        string(process["role"], "process role")
        file_ref(evidence_root, process["binary"])
        binary = process["binary"]["sha256"]
        need(binary in built_digests, "process binary is absent from the build provenance")
        need(process["binary_before"] == process["binary_after"] == binary, "binary changed during process epoch")
        need(type(process["exit_code"]) is int
             and process["exit_code"] == _expected_process_exit(receipt, process["role"])
             and process["termination"] == "exited", "owned process failed/forced/still live")
        need(isinstance(process["argv"], list) and process["argv"] and all(isinstance(x, str) for x in process["argv"]), "missing process argv")
        need(isinstance(process["loaded_files_before"], dict) and process["loaded_files_before"] == process["loaded_files_after"], "loaded dependency drift")
        # File-backed images must be actual retained bytes, never UUID-only
        # cache identities relabeled as file content verification.
        for reference in process_files(process)[1:]:
            file_ref(evidence_root, reference)
        roles.append(process["role"])
    need(len(roles) == len(set(roles)), "duplicate topology process role")
    return roles, receipt_files(receipt)


def evidence_review(case, profile, direction, adapter, published_reference=None):
    """The reviewed contract for this receipt, independent of unrelated slots."""
    expectation = {
        "reference_revision": REVISION,
        "case": {key: case[key] for key in ("id", "operation", "contract")},
        "profile": profile,
        "direction": direction,
        "adapter": adapter,
    }
    if published_reference is not None:
        expectation["published_reference"] = published_reference
    frozen = json.dumps(expectation, sort_keys=True, separators=(",", ":")).encode()
    return {"schema": 1, "kind": "external-release-slot",
            "sha256": hashlib.sha256(frozen).hexdigest()}


def check_publication_identity(reference, identity):
    shape(reference, ("source", "files"), "published reference")
    source = reference["source"]
    shape(source, (*identity, "source_tree_sha256"), "published source identity")
    need(all(source[key] == value for key, value in identity.items()), "published reference differs from the reviewed release")
    digest(source["source_tree_sha256"])
    shape(reference["files"], PUBLICATION_FILES, "published reference files")
    for name in ("archive", "signature"):
        need(reference["files"][name]["sha256"] == identity[name + "_sha256"],
             "published reference does not retain the pinned " + name)


def verify_receipt(raw_receipt, receipt_path, cases, profiles, current_inputs, source_index,
                   evidence_root, adapters, *, published_reference=None):
    """Integrity layer only; a pinned semantic adapter must also verify raw facts."""
    receipt_before = hashlib.sha256(raw_receipt).hexdigest()
    receipt = decode_json(raw_receipt)
    need(isinstance(receipt, dict) and type(receipt.get("schema")) is int and receipt["schema"] in (1, 2), "unknown evidence receipt schema")
    common = ("schema", "kind", "requirement", *SLOT_FIELDS, "result", "implementation_inputs", "build",
              "processes", "artifacts", "observation", "review")
    published = receipt["schema"] == 2
    origin_fields = ("published_reference",) if published else ("reference_revision", "reference_inputs")
    shape(receipt, common + origin_fields, "external receipt")
    need(receipt["kind"] == "external-boundary-receipt" and receipt["result"] == "pass", "failed/unknown receipt is not passing evidence")
    for key in ("requirement", "profile", "direction", "adapter"):
        string(receipt[key], "receipt " + key)
    need(receipt["requirement"] in cases and receipt["direction"] in DIRECTIONS, "unknown case/direction")
    case = cases[receipt["requirement"]]
    profile = profiles.get(receipt["profile"])
    need(profile is not None and case["operation"] in profile["required_operations"],
         "case not covered by receipt topology profile")
    slot = {key: receipt[key] for key in SLOT_FIELDS}
    if published:
        reference = receipt["published_reference"]
        need(published_reference is not None, "no reviewed signed package for this evidence")
        check_publication_identity(reference, published_reference)
        slot["published_release"] = published_reference["version"]
    else:
        need(receipt["reference_revision"] == REVISION and receipt["reference_inputs"] == source_index, "reference inputs/version omitted or drifted")
    need(case["profile_direction_review"] == "reviewed" and slot in case["evidence_slots"],
         "case, profile, direction, adapter and reference have no reviewed evidence slot")
    adapter = adapters.get(receipt["adapter"])
    need(adapter is not None, "unreviewed semantic evidence adapter; raw JSON cannot award interoperability credit")
    need(receipt["implementation_inputs"] == current_inputs(profile), "stale or partial implementation input binding")
    adapter_source = read_adapter(adapter)
    _, review = pinned_bytes(evidence_root, receipt["review"])
    review = decode_json(review)
    shape(review, ("schema", "kind", "sha256"), "slot binding")
    need(type(review["schema"]) is int
         and review == evidence_review(case, profile, receipt["direction"], adapter,
                                       published_reference if published else None),
         "receipt does not bind the reviewed slot")
    roles, references = verify_receipt_artifacts(receipt, evidence_root)
    if published:
        from reference.published_source import archive_tree, tree_digest

        archive = regular(evidence_root, reference["files"]["archive"]["path"])
        package = "gnunet-" + published_reference["version"]
        need(tree_digest(archive_tree(archive, package)) == reference["source"]["source_tree_sha256"],
             "published source tree does not match the retained archive")
    need(set(profile["required_components"]) <= set(roles), "required production role absent")
    need(not set(profile["forbidden_data_plane_substitutions"]) & set(roles), "C/backend/mock replaces Rust production data plane")
    # No shell, no new network/profile run: only a reviewed local observation
    # verifier on frozen artifacts for this exact reviewed slot.
    command = [sys.executable, "-I", "-S", "-B", "-", "--receipt", str(receipt_path), "--evidence-root", str(evidence_root)]
    verified = subprocess.run(command, input=adapter_stdin(adapter_source), check=True, capture_output=True, timeout=60)
    verdict = decode_json(verified.stdout)
    need(verdict == {"receipt_sha256": receipt_before, "semantic_verdict": "pass"} and sha(receipt_path) == receipt_before, "semantic adapter did not verify this exact unchanged receipt")
    need(read_adapter(adapter) == adapter_source, "adapter changed during release verification")
    for reference in references:
        file_ref(evidence_root, reference)
    return slot_key(case, slot)


def review_inputs(requirements, survey, data, reference_source):
    inventories = semantic_summaries(requirements, survey, data)
    return inventories, reviewed_additions(requirements, survey, inventories, data, reference_source)


def evaluate(requirements, bundles, requirements_sha, survey, data=DATA, reference_source=None):
    report, _ = evaluate_reviewed(requirements, bundles, requirements_sha, survey,
                                  review_inputs(requirements, survey, data, reference_source), reference_source)
    return report


def evaluate_reviewed(requirements, bundles, requirements_sha, survey, review, reference_source):
    evidence = [(bundle, bundle.records(requirements_sha)) for bundle in bundles]
    inventories, additions = review
    cases = indexed(requirements["case_obligations"], "case")
    profiles = indexed(requirements["reviewed_partial_profiles"], "profile")
    adapters = indexed(requirements["evidence_adapters"], "semantic adapter")
    dispositions = {}
    published_reference = None
    if additions:
        cases.update({case["id"]: dict(case, profile_direction_review="reviewed")
                      for case in additions["cases"]})
        profiles.update(indexed(additions["profiles"], "catalog profile"))
        adapters.update(indexed(additions["adapters"], "catalog adapter"))
        dispositions = indexed(additions["dispositions"], "catalog disposition")
        published_reference = additions.get("published_reference")
    snapshots = {}

    def current_inputs(profile):
        name = profile["id"]
        if name not in snapshots:
            snapshots[name] = implementation_inputs(ROOT, profile["implementation_inputs"])
        return snapshots[name]

    keys = set()
    for bundle, records in evidence:
        paths = set()
        for ref in records:
            path, raw = pinned_bytes(bundle.root, ref)
            need(ref["path"] not in paths, f"duplicate evidence receipt: {path}")
            paths.add(ref["path"])
            key = verify_receipt(raw, path, cases, profiles, current_inputs, survey["paths"], bundle.root, adapters,
                                 published_reference=published_reference)
            need(key not in keys, f"duplicate case/profile/direction/reference: {key}")
            keys.add(key)
    for name, before in snapshots.items():
        need(implementation_inputs(ROOT, profiles[name]["implementation_inputs"]) == before,
             "profile inputs changed during release verification: " + name)
    for bundle, _ in evidence:
        bundle.verify_unchanged()
    unknowns = [x["id"] for x in requirements["unknowns"] if x["id"] not in dispositions]
    verified_slots, pending_slots, pending_cases = [], [], []
    for case in cases.values():
        slots = []
        for slot in case["evidence_slots"]:
            target = verified_slots if slot_key(case, slot) in keys else slots
            target.append(dict(slot, case=case["id"]))
        pending_slots.extend(slots)
        if case["profile_direction_review"] != "reviewed" or not case["evidence_slots"] or slots:
            pending_cases.append(case["id"])
    draft_cases = [name for row in inventories for name in row["draft_cases"]]
    approved_ops = {row["id"] for row in additions["operations"]} if additions else set()
    approved_profiles = {row["id"] for row in additions["profiles"]} if additions else set()
    excluded = {name for name, row in dispositions.items() if row["decision"] == "boundary-not-selected"}
    pending_review = []
    for inventory in inventories:
        pending_review.extend(name for name in inventory["pending_inventory_review"] if name not in dispositions)
        pending_review.extend(name for name, operation in inventory["operations"].items()
                              if name not in excluded and
                              (name not in approved_ops or not set(operation["case_ids"]) <= cases.keys()))
        pending_review.extend(name for name, profile in inventory["profiles"].items()
                              if name not in approved_profiles and set(profile["required_operations"]) - excluded)
        pending_review.extend(name for name, classification in inventory["registry_classifications"].items()
                              if classification["unknown_obligation"] not in dispositions)
        pending_cases.extend(name for name, case in inventory["cases"].items()
                             if name not in cases and case["operation"] not in excluded)
    reference_source_checked = reference_source is not None
    complete, ready = release_state(unknowns, pending_cases, pending_review, reference_source_checked)
    report = {"status": "external-release-ready" if ready else "external-release-pending", "requirement_stage": requirements["schema"], "required_subsystems": len(SUBSYSTEMS), "required_foundations": len(FOUNDATIONS), "registry_assignments": len(requirements["registry_assignments"]), "reviewed_partial_messages": len(requirements["reviewed_partial_messages"]), "reviewed_partial_operations": len(requirements["reviewed_partial_operations"]), "reviewed_partial_profiles": len(requirements["reviewed_partial_profiles"]), "retained_state_failure_cases": len(requirements["case_obligations"]), "semantic_inventories": len(inventories), "draft_semantic_operations": sum(len(x["draft_operations"]) for x in inventories), "draft_semantic_cases": len(draft_cases), "draft_semantic_profiles": sum(len(x["draft_profiles"]) for x in inventories), "conditional_draft_operations": [name for row in inventories for name in row["conditional_draft_operations"]], "conditional_draft_cases": [name for row in inventories for name in row["conditional_draft_cases"]], "pending_semantic_review": pending_review, "unknown_contracts": unknowns, "pending_cases": pending_cases, "integrity_checked_receipts": len(keys), "complete_semantic_inventory": complete, "full_GNUnet_conformance_verified": ready, "C_helper_mapping_required": False, "reference_source_checked": reference_source_checked, "release_ready": ready}
    if additions is not None:
        report["reviewed_additions"] = {
            section: [row["id"] for row in additions[section]]
            for section in ("operations", "cases", "profiles", "adapters", "dispositions")
        }
    report["implementation_input_count"] = len({path for snapshot in snapshots.values() for path in snapshot})
    report["verified_evidence_slots"] = verified_slots
    report["pending_evidence_slots"] = pending_slots
    return report, {name: (profiles[name]["implementation_inputs"], before)
                    for name, before in snapshots.items()}


def independent_reports(requirements, roots, requirements_sha, survey, data, reference_source):
    """Check private, fully assembled candidates within one reference scan."""
    review = review_inputs(requirements, survey, data, reference_source)
    results = []
    checked = []
    for root in roots:
        row = {"bundle": str(root)}
        try:
            bundle = EvidenceBundle.read(root)
            report, inputs = evaluate_reviewed(requirements, [bundle], requirements_sha, survey,
                                               review, reference_source)
            checked.append((bundle, inputs, row))
            row["report"] = report
        except VERIFICATION_ERRORS as error:
            row["error"] = str(error)
        results.append(row)

    # A previously accepted candidate may have been checked before another
    # slot ran. Recheck its index and build inputs before handing it back.
    current = {}
    for bundle, inputs, row in checked:
        try:
            bundle.verify_unchanged()
            for name, (scope, before) in inputs.items():
                if name not in current:
                    current[name] = implementation_inputs(ROOT, scope)
                need(current[name] == before, "profile inputs changed during release verification: " + name)
        except VERIFICATION_ERRORS as error:
            del row["report"]
            row["error"] = str(error)
    return results


def release_state(unknowns, pending_cases, pending_semantic_review, reference_source_checked):
    """Readiness is derived from unresolved requirements, never a result label.

    Callers must first validate the pinned normative floor and every receipt.
    This function cannot approve or resolve a semantic review obligation.
    """
    complete = not unknowns and not pending_semantic_review
    return complete, complete and not pending_cases and reference_source_checked is True


def require_release(report):
    need(report["release_ready"] is True and report["complete_semantic_inventory"] is True and report.get("reference_source_checked") is True and not report["unknown_contracts"] and not report["pending_cases"], "external release blocked: unknown/pending external contracts or current source-bound semantic evidence; C internal helper mappings are not required")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--historical-stage1", action="store_true", help="Read the immutable stage1 pending requirement format; never silently downgrade the canonical stage2 gate")
    parser.add_argument("--reference-source", type=Path, default=os.environ.get("GNUNET_REFERENCE_SOURCE"))
    parser.add_argument("--evidence-bundle", type=Path, action="append",
                        help="Read ROOT/index.json and resolve its files under ROOT (repeatable)", metavar="ROOT")
    parser.add_argument("--independent-bundles", action="store_true",
                        help="Report each staged bundle separately under one reference check")
    parser.add_argument("--evidence-index", type=Path, help="Use a custom index for single-root evidence")
    parser.add_argument("--evidence-root", type=Path, help="Set the artifact root for single-root evidence")
    parser.add_argument("--no-evidence", action="store_true",
                        help="Check the reference and requirements with an empty evidence set")
    args = parser.parse_args()
    if args.evidence_bundle and (args.evidence_index is not None or args.evidence_root is not None):
        parser.error("--evidence-bundle cannot be combined with --evidence-index or --evidence-root")
    if args.no_evidence and (args.evidence_bundle or args.evidence_index is not None or args.evidence_root is not None):
        parser.error("--no-evidence cannot be combined with evidence inputs")
    if args.independent_bundles and (args.strict or not args.evidence_bundle):
        parser.error("--independent-bundles requires explicit bundles and cannot be strict")
    legacy = read_data()
    validate(*legacy, source=args.reference_source)
    data = DATA / "history/stage1" if args.historical_stage1 else DATA
    requirements, survey, schema, lock = read_requirements(data, historical=args.historical_stage1)
    validate_requirements(requirements, survey, schema, legacy, data, args.reference_source)
    if args.reference_source:
        need(tracked_inputs(args.reference_source) == survey["paths"], "whole reference survey path/type/source drift")
    if args.independent_bundles:
        report = independent_reports(requirements, args.evidence_bundle, lock["requirements_sha256"],
                                     survey, data, args.reference_source)
        read_requirements(data, historical=args.historical_stage1)
    else:
        if args.no_evidence:
            bundles = []
        elif args.evidence_bundle:
            bundles = [EvidenceBundle.read(root) for root in args.evidence_bundle]
        else:
            index_path = args.evidence_index or Path(os.environ.get("GNUNET_RELEASE_EVIDENCE_INDEX", data / "release-evidence.json"))
            evidence_root = args.evidence_root or Path(os.environ.get("GNUNET_RELEASE_EVIDENCE_ROOT", ROOT))
            bundles = [EvidenceBundle.read(evidence_root, index_path)]
        report = evaluate(requirements, bundles, lock["requirements_sha256"], survey, data, args.reference_source)
    if REVIEW_CATALOG_SHA256 is not None and not args.historical_stage1:
        file_ref(data, {"path": REVIEW_CATALOG_NAME, "sha256": REVIEW_CATALOG_SHA256})
    if args.reference_source:
        need(tracked_inputs(args.reference_source) == survey["paths"], "reference inputs changed during release verification")
    # The full pending identities make omissions independently inspectable.
    print(json.dumps(report, sort_keys=True), flush=True)
    if args.strict:
        require_release(report)


if __name__ == "__main__":
    try:
        main()
    except VERIFICATION_ERRORS as error:
        raise SystemExit("external-release: " + str(error)) from error
