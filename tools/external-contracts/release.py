#!/usr/bin/env python3
"""Check external release readiness against the current reviewed baseline."""
import argparse
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import quote

from semantic import source_ref, unique_strings, validate_inventory

from inventory import DATA, FOUNDATIONS, REVISION, ROOT, SUBSYSTEMS, Invalid, canonical_digest, indexed, need

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from reference.policy import published_target

# Update this pin when the current release baseline is reviewed.
RELEASE_LOCK_SHA256 = "7600aadc4db69fd1fdc4fcae9323e83971f2d32289414febc1bfe7b6b8bf1e74"
REVIEW_CATALOG_NAME = "release-review-catalog.json"
DIRECTIONS = {"C-to-Rust", "Rust-to-C", "mixed", "negative", "recovery", "artifact", "oracle"}
SLOT_FIELDS = ("profile", "direction", "adapter")
PUBLICATION_FILES = ("archive", "signature", "signing_key", "verification")
GENERATED_DIRS = {"target", ".git", "__pycache__"}
GIT_RECEIPT_SCHEMA = 1
PUBLISHED_RECEIPT_SCHEMA = 2
LOCAL_RESULT_ENV = "GNUNET_CI_LOCAL_RESULT"
LOCAL_INPUT_ROOT = "input-root"
VERIFICATION_ERRORS = (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError)


def local_result_enabled():
    return os.environ.get(LOCAL_RESULT_ENV) == "1"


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
    """Hash and consume the same bytes for a content-addressed reference."""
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


@dataclass
class ReviewSnapshot:
    """Checkout-owned review inputs and digests shared by one verification."""

    files: dict[tuple[Path, str], bytes] = field(default_factory=dict)
    published_trees: dict[tuple[str, str], str] = field(default_factory=dict)

    def read(self, root, name):
        key = (Path(root), name)
        if key not in self.files:
            need(GENERATED_DIRS.isdisjoint(relative(name).parts), "generated path in review inputs: " + name)
            self.files[key] = regular(root, name).read_bytes()
        return self.files[key]

    def verify_unchanged(self):
        for (root, name), raw in self.files.items():
            need(regular(root, name).read_bytes() == raw,
                 "review input changed during release verification: " + name)

    def published_tree_digest(self, root, archive, version):
        """Derive the tree once for an archive verified by its file reference."""
        key = (version, archive["sha256"])
        if key not in self.published_trees:
            from reference.published_source import archive_tree, tree_digest

            path = regular(root, archive["path"])
            self.published_trees[key] = tree_digest(archive_tree(path, "gnunet-" + version))
        return self.published_trees[key]


@dataclass(frozen=True)
class EvidenceBundle:
    """An index snapshot and the root that owns every file it references."""

    root: Path
    index_path: Path
    index_bytes: bytes

    @classmethod
    def read(cls, root):
        root = Path(root).resolve()
        path = regular(root, "index.json")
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

    def read_records(self, requirements_sha):
        paths = set()
        for ref in self.records(requirements_sha):
            path, raw = pinned_bytes(self.root, ref)
            need(path not in paths, f"duplicate evidence receipt: {path}")
            paths.add(path)
            yield path, raw


def local_result_name(case, profile, direction, origin):
    need(all(isinstance(part, str) and re.fullmatch(r"[A-Za-z0-9_.:-]+", part)
             for part in (case, profile, direction)) and origin in ("pinned", "published"),
         "invalid local result identity")
    return f"{profile}--{quote(case, safe='')}--{direction}--{origin}.json"


def receipt_origin(receipt):
    schema = receipt["schema"]
    need(type(schema) is int and schema in (GIT_RECEIPT_SCHEMA, PUBLISHED_RECEIPT_SCHEMA),
         "unknown evidence receipt schema")
    return "published" if schema == PUBLISHED_RECEIPT_SCHEMA else "pinned"


@dataclass(frozen=True)
class LocalResult:
    """One receipt produced in this job, checked against the original files."""

    root: Path
    path: Path
    reference_source_checked: bool

    def read_records(self, _requirements_sha):
        path = regular(self.path.parent, self.path.name)
        raw = path.read_bytes()
        receipt = decode_json(raw)
        origin = receipt_origin(receipt)
        need(origin != "pinned" or self.reference_source_checked,
             f"local pinned result needs the reference checkout: {path}")
        name = local_result_name(receipt["requirement"], receipt["profile"], receipt["direction"], origin)
        need(path.name == name, f"local result identity mismatch: {path}")
        yield path, raw


def local_results(directory, *, reference_source_checked):
    if not directory.exists() and not directory.is_symlink():
        return
    need(not directory.is_symlink() and directory.is_dir(), f"invalid local result directory: {directory}")
    root = Path(regular(directory, LOCAL_INPUT_ROOT).read_text())
    need(root.is_absolute() and root == root.resolve() and root.is_dir(),
         f"invalid local input root: {root}")
    for path in sorted(directory.iterdir()):
        if path.name != LOCAL_INPUT_ROOT:
            yield LocalResult(root, path, reference_source_checked)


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


def locked_bytes(snapshot, data, name, expected):
    raw = snapshot.read(data, name)
    need(hashlib.sha256(raw).hexdigest() == expected, "unreviewed release input: " + name)
    return raw


def read_requirements(data=DATA, *, snapshot=None):
    """Load the current baseline and consume the bytes verified by its lock."""
    snapshot = ReviewSnapshot() if snapshot is None else snapshot
    lock = decode_json(locked_bytes(snapshot, data, "release-lock.json", RELEASE_LOCK_SHA256))
    shape(lock, ("schema", "kind", "reference_revision", "requirements_sha256",
                 "source_index_sha256", "review", "semantic_inventories"), "release lock")
    need(type(lock["schema"]) is int and lock["schema"] == 2
         and lock["kind"] == "reviewed-external-release-lock"
         and lock["reference_revision"] == REVISION, "unknown release lock target")
    requirements, survey = (
        decode_json(locked_bytes(snapshot, data, name, lock[key]))
        for name, key in (("release-requirements.json", "requirements_sha256"),
                          ("release-source-index.json", "source_index_sha256"))
    )
    validate_requirements(requirements, survey, lock)
    return requirements, survey, lock


def unknown_contract_ids(requirements):
    registry = indexed(requirements["registry_assignments"], "registry assignment")
    referenced = {name for operation in requirements["reviewed_partial_operations"] for name in operation["messages"]}
    historical = set()
    for name, review in indexed(requirements["reviewed_partial_messages"], "partial registry review").items():
        if review["disposition"] != "no-current-runtime-reference":
            continue
        need(name in registry and type(review["number"]) is int and review["number"] == registry[name]["number"]
             and review["boundary"] == "reference-only" and review["required"] is False
             and review["source_references"] == [] and name not in referenced,
             "invalid historical registry review: " + name)
        historical.add(name)
    nonregistry = indexed(requirements["nonregistry_obligations"], "nonregistry obligation")
    surveys = indexed(requirements["survey_obligations"], "survey obligation")
    for name, row in surveys.items():
        shape(row, ("id", "reason"), "survey obligation")
        string(name, "survey obligation identity")
        need(name.startswith("survey:") and name != "survey:", "invalid survey obligation identity")
        string(row["reason"], "survey obligation reason")
    return (
        *(f"owner:{name}" for name in requirements["required_subsystems"] + requirements["required_foundations"]),
        *(f"registry:{name}" for name in registry if name not in historical),
        *(f"nonregistry:{name}" for name in nonregistry),
        *surveys,
    )


def validate_requirements(requirements, survey, lock):
    shape(requirements, ("schema", "kind", "reference_revision", "required_subsystems", "required_foundations",
                         "C_helper_mapping_required", "registry_assignments",
                         "reviewed_partial_messages", "reviewed_partial_operations", "reviewed_partial_profiles",
                         "nonregistry_obligations", "survey_obligations", "case_obligations", "evidence_adapters",
                         "source_index_sha256", "semantic_inventories"), "release requirements")
    need(type(requirements["schema"]) is int and requirements["schema"] == 2
         and requirements["kind"] == "external-release-requirements"
         and requirements["reference_revision"] == REVISION, "unknown release requirements")
    need(requirements["required_subsystems"] == list(SUBSYSTEMS)
         and requirements["required_foundations"] == list(FOUNDATIONS)
         and requirements["C_helper_mapping_required"] is False, "release owner scope or Rust-native policy changed")
    need(requirements["source_index_sha256"] == lock["source_index_sha256"], "requirements bind a different reference source index")
    need(requirements["semantic_inventories"] == lock["semantic_inventories"], "requirements bind different semantic inventories")
    shape(survey, ("schema", "kind", "reference_revision", "paths", "compiled_active",
                   "external_semantics_complete", "submodule_contents_reviewed"), "source survey")
    need(survey["schema"] == 1 and survey["kind"] == "reference-tracked-survey-inputs"
         and survey["reference_revision"] == REVISION and survey["compiled_active"] is False
         and survey["external_semantics_complete"] is False and survey["submodule_contents_reviewed"] is False,
         "source survey falsely claims semantic/build activation or has a different revision")


def semantic_summaries(requirements, survey, data=DATA, reference_source=None, *, snapshot=None):
    snapshot = ReviewSnapshot() if snapshot is None else snapshot
    references = indexed(requirements["semantic_inventories"], "semantic inventory reference")
    need(references, "semantic inventory extension omitted")
    result = []
    for row in references.values():
        shape(row, ("id", "path", "sha256"), "semantic inventory reference")
        inventory = decode_json(locked_bytes(snapshot, data, row["path"], row["sha256"]))
        need(inventory.get("owner") == row["id"], "semantic inventory owner/reference mismatch")
        result.append(validate_inventory(inventory, requirements["registry_assignments"], survey["paths"],
                                         REVISION, DIRECTIONS, reference_source))
    return result


def reviewed_additions(requirements, survey, drafts, data, reference_source, *, snapshot=None):
    """Validate the catalog against current requirements and source citations."""
    if snapshot is None:
        snapshot = ReviewSnapshot()
    catalog = decode_json(snapshot.read(data, REVIEW_CATALOG_NAME))
    publication = ("published_reference",) if isinstance(catalog, dict) and "published_reference" in catalog else ()
    shared = ("implementation_input_scopes",) if isinstance(catalog, dict) and "implementation_input_scopes" in catalog else ()
    shape(catalog, ("schema", "kind", "release_lock_sha256", "reference_revision",
                    "operations", "profiles", "cases", "adapters", "dispositions") + publication + shared, "review catalog")
    need(type(catalog["schema"]) is int and catalog["schema"] == 2
         and catalog["kind"] == "external-release-review-catalog"
         and catalog["release_lock_sha256"] == RELEASE_LOCK_SHA256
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
    unknowns = set(unknown_contract_ids(requirements))
    need(all(f"registry:{name}" in unknowns for name in draft_messages),
         "historical registry review conflicts with a semantic inventory")
    reserved = unknowns | {f"registry:{row['id']}" for row in requirements["registry_assignments"]}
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
        read_adapter(adapter, snapshot=snapshot)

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


def read_adapter(adapter, *, snapshot=None):
    if snapshot is None:
        snapshot = ReviewSnapshot()
    support = ("support",) if isinstance(adapter, dict) and "support" in adapter else ()
    shape(adapter, ("id", "script", "review") + support, "adapter")
    string(adapter["id"], "semantic verifier identity")
    string(adapter["review"], "semantic verifier review")
    string(adapter["script"], "semantic verifier script")
    raw = snapshot.read(ROOT, adapter["script"])
    if not support:
        return raw, ()
    refs = adapter["support"]
    if isinstance(refs, dict):
        shape(refs, ("path",), "adapter support")
        string(refs["path"], "semantic verifier support path")
        refs = [{**refs, "module": Path(refs["path"]).stem}]
    need(isinstance(refs, list) and refs, "empty/invalid adapter support")
    modules, files = {}, {adapter["script"]}
    for ref in refs:
        shape(ref, ("module", "path"), "adapter support")
        name, path = ref["module"], ref["path"]
        string(name, "adapter support module")
        parts = name.split(".")
        module = relative(path)
        need(all(part.isascii() and part.isidentifier() for part in parts)
             and module.parts[-len(parts):] == (*parts[:-1], parts[-1] + ".py")
             and path not in files and name not in modules
             and not any(name.startswith(old + ".") or old.startswith(name + ".") for old in modules),
             "invalid or duplicate semantic verifier support module")
        modules[name] = snapshot.read(ROOT, path)
        files.add(path)
    return raw, tuple(modules.items())


def adapter_stdin(sources):
    entry, support = sources
    if not support:
        return entry
    # Virtual packages have no search path. Only preloaded checkout sources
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
            build["receipt"], receipt["observation"], *publication_files(receipt).values(),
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


def unique_file_refs(references):
    """Use one digest per path within a verification phase."""
    by_path = {}
    for ref in references:
        shape(ref, ("path", "sha256"), "file reference")
        digest(ref["sha256"])
        path = ref["path"]
        relative(path)
        need(by_path.setdefault(path, ref) == ref, "conflicting artifact digests: " + path)
    return by_path


def verify_receipt_artifacts(receipt, evidence_root):
    """Validate referenced bytes and lifecycle independently of review authority."""
    shape(receipt["build"], ("profile", "argv", "toolchain", "binaries", "inputs", "receipt"), "build provenance")
    string(receipt["build"]["profile"], "build profile")
    need(isinstance(receipt["build"]["argv"], list) and receipt["build"]["argv"] and all(isinstance(x, str) for x in receipt["build"]["argv"]), "missing build argv")
    need(isinstance(receipt["build"]["toolchain"], dict) and receipt["build"]["toolchain"], "missing actual compiler/toolchain")
    need(isinstance(receipt["build"]["binaries"], list), "invalid build binaries")
    need(receipt["build"]["binaries"], "missing actual built binaries")
    need(isinstance(receipt["build"]["inputs"], list) and receipt["build"]["inputs"], "missing configured/generated/dependency build inputs")
    artifacts = receipt["artifacts"]
    need(isinstance(artifacts, list) and artifacts and len({x["path"] for x in artifacts}) == len(artifacts), "duplicate/missing raw artifacts")
    roles = []
    need(isinstance(receipt["processes"], list) and receipt["processes"], "missing process lifecycle observations")
    for process in receipt["processes"]:
        shape(process, ("role", "argv", "binary", "binary_before", "binary_after", "exit_code", "termination", "loaded_files_before", "loaded_files_after"), "process")
        string(process["role"], "process role")
        need(type(process["exit_code"]) is int
             and process["exit_code"] == _expected_process_exit(receipt, process["role"])
             and process["termination"] == "exited", "owned process failed/forced/still live")
        need(isinstance(process["argv"], list) and process["argv"] and all(isinstance(x, str) for x in process["argv"]), "missing process argv")
        need(isinstance(process["loaded_files_before"], dict) and process["loaded_files_before"] == process["loaded_files_after"], "loaded dependency drift")
        roles.append(process["role"])
    need(len(roles) == len(set(roles)), "duplicate topology process role")
    references = unique_file_refs(receipt_files(receipt))
    built_digests = {binary["sha256"] for binary in receipt["build"]["binaries"]}
    for process in receipt["processes"]:
        binary = process["binary"]["sha256"]
        need(binary in built_digests, "process binary is absent from the build provenance")
        need(process["binary_before"] == process["binary_after"] == binary, "binary changed during process epoch")

    for ref in references.values():
        file_ref(evidence_root, ref)
    return roles, references.values()


def slot_binding_digest(case, profile, direction, adapter, published_reference=None, *, adapter_source=None):
    """The reviewed contract for this receipt, independent of unrelated slots."""
    entry, modules = read_adapter(adapter) if adapter_source is None else adapter_source
    # Keep the slot binding's shape independent of how the catalog stores
    # paths. Derive the digests from the same bytes the verifier executes.
    binding = dict(adapter, sha256=hashlib.sha256(entry).hexdigest())
    if isinstance(adapter.get("support"), dict):
        binding["support"] = dict(adapter["support"], sha256=hashlib.sha256(modules[0][1]).hexdigest())
    elif "support" in adapter:
        binding["support"] = [dict(ref, sha256=hashlib.sha256(raw).hexdigest())
                              for ref, (_, raw) in zip(adapter["support"], modules, strict=True)]
    expectation = {
        "reference_revision": REVISION,
        "case": {key: case[key] for key in ("id", "operation", "contract")},
        "profile": profile,
        "direction": direction,
        "adapter": binding,
    }
    if published_reference is not None:
        expectation["published_reference"] = published_reference
    return canonical_digest(expectation)


def check_publication_identity(reference, identity):
    need(identity is not None, "no reviewed signed package for this evidence")
    shape(reference, ("source", "files"), "published reference")
    source = reference["source"]
    shape(source, (*identity, "source_tree_sha256"), "published source identity")
    need(all(source[key] == value for key, value in identity.items()), "published reference differs from the reviewed release")
    digest(source["source_tree_sha256"])
    shape(reference["files"], PUBLICATION_FILES, "published reference files")
    for name in ("archive", "signature"):
        need(reference["files"][name]["sha256"] == identity[name + "_sha256"],
             "published reference does not retain the pinned " + name)


def verify_receipt(raw_receipt, receipt_path, cases, profiles, current_inputs, source_digest,
                   evidence_root, adapters, *, published_reference=None, snapshot=None):
    """Check receipt integrity and run its reviewed adapter on the raw facts."""
    receipt_before = hashlib.sha256(raw_receipt).hexdigest()
    receipt = decode_json(raw_receipt)
    need(isinstance(receipt, dict), "invalid evidence receipt")
    common = ("schema", "kind", "requirement", *SLOT_FIELDS, "result", "implementation_inputs", "build",
              "processes", "artifacts", "observation", "slot_binding_sha256")
    published = receipt_origin(receipt) == "published"
    origin_fields = ("published_reference",) if published else ("reference_revision", "reference_inputs_sha256")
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
        check_publication_identity(reference, published_reference)
        slot["published_release"] = published_reference["version"]
    else:
        need(receipt["reference_revision"] == REVISION and receipt["reference_inputs_sha256"] == source_digest, "reference inputs/version omitted or drifted")
    need(case["profile_direction_review"] == "reviewed" and slot in case["evidence_slots"],
         "case, profile, direction, adapter and reference have no reviewed evidence slot")
    adapter = adapters.get(receipt["adapter"])
    need(adapter is not None, "unreviewed semantic evidence adapter; raw JSON cannot award interoperability credit")
    need(receipt["implementation_inputs"] == current_inputs(profile), "stale or partial implementation input binding")
    adapter_source = read_adapter(adapter, snapshot=snapshot)
    need(receipt["slot_binding_sha256"] == slot_binding_digest(case, profile, receipt["direction"], adapter,
                                                             published_reference if published else None,
                                                             adapter_source=adapter_source),
         "receipt does not bind the reviewed slot")
    roles, references = verify_receipt_artifacts(receipt, evidence_root)
    if published:
        trees = ReviewSnapshot() if snapshot is None else snapshot
        actual = trees.published_tree_digest(evidence_root, reference["files"]["archive"], published_reference["version"])
        need(actual == reference["source"]["source_tree_sha256"],
             "published source tree does not match the retained archive")
    need(set(profile["required_components"]) <= set(roles), "required production role absent")
    need(not set(profile["forbidden_data_plane_substitutions"]) & set(roles), "C/backend/mock replaces Rust production data plane")
    # No shell, no new network/profile run: only a reviewed local observation
    # verifier on frozen artifacts for this exact reviewed slot.
    command = [sys.executable, "-I", "-S", "-B", "-", "--receipt", str(receipt_path), "--evidence-root", str(evidence_root)]
    verified = subprocess.run(command, input=adapter_stdin(adapter_source), check=True, capture_output=True, timeout=60)
    verdict = decode_json(verified.stdout)
    need(verdict == {"receipt_sha256": receipt_before, "semantic_verdict": "pass"} and sha(receipt_path) == receipt_before, "semantic adapter did not verify this exact unchanged receipt")
    if snapshot is None:
        need(read_adapter(adapter) == adapter_source, "adapter changed during release verification")
    for reference in references:
        file_ref(evidence_root, reference)
    return slot_key(case, slot)


def review_inputs(requirements, survey, data, reference_source, *, snapshot):
    inventories = semantic_summaries(requirements, survey, data, reference_source, snapshot=snapshot)
    additions = reviewed_additions(requirements, survey, inventories, data, reference_source, snapshot=snapshot)
    return inventories, additions


def evaluate(requirements, bundles, requirements_sha, survey, data=DATA, reference_source=None, *, snapshot=None,
             report_invalid_evidence=False):
    snapshot = ReviewSnapshot() if snapshot is None else snapshot
    review = review_inputs(requirements, survey, data, reference_source, snapshot=snapshot)
    report = evaluate_reviewed(requirements, bundles, requirements_sha, canonical_digest(survey["paths"]),
                               review, reference_source, snapshot=snapshot,
                               report_invalid_evidence=report_invalid_evidence)
    snapshot.verify_unchanged()
    return report


def evidence_slots(bundles, requirements_sha, verify_record, *, report_invalid):
    """Check each input before awarding credit for any of its slots."""
    invalid = {}

    def note_failure(label, error):
        if not report_invalid:
            raise error
        detail = error.stderr if isinstance(error, subprocess.CalledProcessError) else None
        invalid[label] = detail.decode(errors="replace").strip() if detail else str(error)

    keys = set()
    checked = []
    for item in bundles:
        label = str(item.path if isinstance(item, LocalResult) else
                    item.root if isinstance(item, EvidenceBundle) else item)
        local = set()
        try:
            bundle = EvidenceBundle.read(item) if isinstance(item, Path) else item
            for path, raw in bundle.read_records(requirements_sha):
                key = verify_record(raw, path, bundle.root)
                need(key not in local and (report_invalid or key not in keys),
                     f"duplicate case/profile/direction/reference: {key}")
                local.add(key)
        except VERIFICATION_ERRORS as error:
            note_failure(label, error)
        else:
            checked.append((label, bundle, local))
            if not report_invalid:
                keys.update(local)

    unchanged = []
    for label, bundle, local in checked:
        try:
            if isinstance(bundle, EvidenceBundle):
                bundle.verify_unchanged()
        except VERIFICATION_ERRORS as error:
            note_failure(label, error)
        else:
            unchanged.append((label, local))

    if report_invalid:
        owners = {}
        for label, local in unchanged:
            for key in sorted(local, key=repr):
                if key in owners:
                    message = f"duplicate case/profile/direction/reference: {key}"
                    invalid.setdefault(owners[key], message)
                    invalid.setdefault(label, message)
                else:
                    owners[key] = label
        keys.update(key for label, local in unchanged if label not in invalid for key in local)

    return keys, [{"input": name, "error": error} for name, error in invalid.items()]


def evaluate_reviewed(requirements, bundles, requirements_sha, source_digest, review, reference_source,
                      *, snapshot, report_invalid_evidence=False):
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

    def verify_record(raw, path, root):
        return verify_receipt(raw, path, cases, profiles, current_inputs, source_digest, root, adapters,
                              published_reference=published_reference, snapshot=snapshot)

    keys, invalid_evidence = evidence_slots(bundles, requirements_sha, verify_record,
                                        report_invalid=report_invalid_evidence)
    for name, before in snapshots.items():
        need(implementation_inputs(ROOT, profiles[name]["implementation_inputs"]) == before,
             "profile inputs changed during release verification: " + name)
    reference_source_checked = reference_source is not None
    verified_slots, pending_slots, pending_cases = [], [], []
    for case in cases.values():
        missing_slot = False
        for slot in case["evidence_slots"]:
            if slot_key(case, slot) in keys:
                verified_slots.append(dict(slot, case=case["id"]))
            else:
                pending_slots.append(dict(slot, case=case["id"]))
                missing_slot = True
        if case["profile_direction_review"] != "reviewed" or not case["evidence_slots"] or missing_slot:
            pending_cases.append(case["id"])

    unknowns = [name for name in unknown_contract_ids(requirements) if name not in dispositions]
    approved_ops = {row["id"] for row in additions["operations"]} if additions else set()
    approved_profiles = {row["id"] for row in additions["profiles"]} if additions else set()
    excluded = {name for name, row in dispositions.items() if row["decision"] == "boundary-not-selected"}
    pending_review = []
    for inventory in inventories:
        # Owners and registry assignments already block via unknown_contracts.
        pending_review.extend(name for name, operation in inventory["operations"].items()
                              if name not in excluded and
                              (name not in approved_ops or not set(operation["case_ids"]) <= cases.keys()))
        pending_review.extend(name for name, profile in inventory["profiles"].items()
                              if name not in approved_profiles and set(profile["required_operations"]) - excluded)
        pending_cases.extend(name for name, case in inventory["cases"].items()
                             if name not in cases and case["operation"] not in excluded)
    report = {
        "release_ready": not invalid_evidence and release_ready(unknowns, pending_cases, pending_review, reference_source_checked),
        "reference_source_checked": reference_source_checked,
        "unknown_contracts": unknowns,
        "pending_semantic_review": pending_review,
        "pending_cases": pending_cases,
        "pending_evidence_slots": pending_slots,
        "verified_evidence_slots": verified_slots,
    }
    if report_invalid_evidence:
        report["invalid_evidence"] = invalid_evidence
    return report


def release_ready(unknowns, pending_cases, pending_semantic_review, reference_source_checked):
    return reference_source_checked and not (unknowns or pending_cases or pending_semantic_review)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--reference-source", type=Path, default=os.environ.get("GNUNET_REFERENCE_SOURCE"))
    parser.add_argument("--evidence-bundle", type=Path, action="append", default=[],
                        help="Read ROOT/index.json and resolve its files under ROOT (repeatable)", metavar="ROOT")
    parser.add_argument("--run-results", type=Path, action="append", default=[], metavar="DIR",
                        help="Read results against original inputs in the same CI job (repeatable)")
    parser.add_argument("--report-invalid-evidence", action="store_true",
                        help="Report rejected inputs and continue checking the others")
    args = parser.parse_args()
    snapshot = ReviewSnapshot()
    requirements, survey, lock = read_requirements(snapshot=snapshot)
    if args.reference_source:
        need(tracked_inputs(args.reference_source) == survey["paths"], "whole reference survey path/type/source drift")
    inputs = list(args.evidence_bundle)
    for directory in args.run_results:
        inputs.extend(local_results(directory, reference_source_checked=args.reference_source is not None))
    report = evaluate(requirements, inputs, lock["requirements_sha256"], survey, DATA, args.reference_source,
                      snapshot=snapshot, report_invalid_evidence=args.report_invalid_evidence)
    if args.reference_source:
        need(tracked_inputs(args.reference_source) == survey["paths"], "reference inputs changed during release verification")
    # The full pending identities make omissions independently inspectable.
    print(json.dumps(report, sort_keys=True), flush=True)
    if args.report_invalid_evidence:
        need(not report["invalid_evidence"], "invalid evidence: inspect invalid_evidence in the report")
    if args.strict:
        need(report["release_ready"], "release blocked: inspect the reference check and pending requirements in the report")


if __name__ == "__main__":
    try:
        main()
    except VERIFICATION_ERRORS as error:
        raise SystemExit("external-release: " + str(error)) from error
