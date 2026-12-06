"""Build the same full-feature session candidate for each standalone C verifier."""

import json
from pathlib import Path
import re
import shutil

from rust_build.lints import standalone_lints


def prepare_candidate(package, repository, destination):
    destination.mkdir()
    for directory in ("src", "examples", "tests"):
        shutil.copytree(package / directory, destination / directory)
    template = (package / "Cargo.toml.in").read_text()
    # The placeholder is inside a TOML basic string.
    repository_path = json.dumps(str(repository), ensure_ascii=False)[1:-1]
    rendered = template.replace("@REPOSITORY@", repository_path)
    lint_tables = standalone_lints((repository / "Cargo.toml").read_text())
    (destination / "Cargo.toml").write_text(f"{rendered.rstrip()}\n\n{lint_tables}")
    shutil.copy2(repository / "Cargo.lock", destination / "Cargo.lock")


def all_features_manifest(manifest):
    return ["--manifest-path", str(manifest), "--all-features"]


def manifest_package(metadata, manifest):
    manifest = manifest.resolve()
    return next(p for p in metadata["packages"] if Path(p["manifest_path"]).resolve() == manifest)


def dependency_contract(metadata, manifest):
    package = manifest_package(metadata, manifest)
    return package["features"], sorted(package["dependencies"], key=lambda d: json.dumps(d, sort_keys=True))


def noalloc_graph(metadata, manifest):
    """Walk normal target edges of the isolated candidate, omitting host tools."""
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    root = manifest_package(metadata, manifest)
    if set(nodes[root["id"]]["features"]) != set(root["features"]):
        raise ValueError("normal graph did not resolve all declared session features")
    pending, observed = [root["id"]], {}
    while pending:
        ident = pending.pop()
        if ident in observed:
            continue
        name, node = packages[ident]["name"], nodes[ident]
        if {"alloc", "std"}.intersection(node["features"]):
            raise ValueError(f"normal dependency graph enabled std or alloc: {name}")
        observed[ident] = {"name": name, "features": node["features"]}
        for edge in node["deps"]:
            if not any(kind["kind"] is None for kind in edge["dep_kinds"]):
                continue
            if any("proc-macro" in target["kind"] for target in packages[edge["pkg"]]["targets"]):
                continue
            pending.append(edge["pkg"])
    return observed


def check_full_suite(output, package):
    """Require every public, HPKE and GCM witness plus the independent oracle/owner controls."""
    suites = {}
    for module, file in (
        ("", "tests/independent.rs"),
        ("hpke::tests::", "src/hpke/tests.rs"),
        ("gcm::tests::", "src/gcm/tests.rs"),
    ):
        names = re.findall(r"#\[test\]\s*fn\s+(\w+)", (package / file).read_text())
        if not names or any(f"test {module}{name} ... ok" not in output for name in names):
            raise ValueError(f"missing passing Rust witnesses in {file}")
        suites[file] = names
    oracles = {
        "oracle_tests::normal_c_library_vectors",
        "hpke::tests::normal_c_public_contexts_and_rust_ciphertexts_accepted_by_c",
        "gcm::tests::normal_c_gcrypt_and_exact_udp_source_components_accept_actual_rust_ciphertexts",
    }
    ignored = set(re.findall(r"^test (\S+) \.\.\. ignored\b", output, re.M))
    if ignored != oracles:
        raise ValueError(f"unexpected ignored Rust tests: {ignored ^ oracles}")
    for file, owner in (("src/exchange.rs", "exchange::EcdheSecret"), ("src/elligator.rs", "elligator::Secret")):
        expected = (package / file).read_text().count("```compile_fail")
        matches = re.findall(r"^test .* - " + re.escape(owner) + r" \(line \d+\) - compile fail \.\.\. ok$", output, re.M)
        if not expected or len(matches) != expected:
            raise ValueError(f"missing ownership compile failures for {owner}")
    summaries = re.findall(r"^test result: ok\. (\d+) passed; 0 failed; (\d+) ignored; 0 measured; 0 filtered out;", output, re.M)
    if len(summaries) != output.count("test result:") or not summaries:
        raise ValueError("expected unfiltered, successful Cargo test suites")
    return {
        "suites": suites,
        "ignored_external_oracles": sorted(ignored),
        "summaries": [{"passed": int(p), "ignored": int(i)} for p, i in summaries],
    }
