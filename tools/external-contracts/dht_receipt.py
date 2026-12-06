"""Assemble a DHT observation and native build projection for release review."""

import sys

import release as gate

for directory in ("tools", "tools/reference", "tools/ci/reference"):
    sys.path.insert(0, str(gate.ROOT / directory))
from reference.daemon_compare.inputs import source_revision

from dht_evidence import reference_record, validate_build
from reviewed_slot import ReviewedSlot
from statistics_watch_initial import Artifacts, decode, require
from statistics_watch_receipt import check_elf, export, original_ref, reference_fields, regular_ref


def load_review(slot, source=None):
    identity = slot.identity
    return ReviewedSlot.load(identity["requirement"], identity["profile"], identity["adapter"], slot.direction, source)


def assemble(evidence, root, source, rust_build, run, output, selection):
    root = root.resolve()
    review = load_review(selection, source)
    inputs = review.implementation_inputs()
    tracked = gate.tracked_inputs(source) if source is not None else None

    receipt = {"kind": "external-boundary-receipt", **selection.identity,
               "result": "pass", "implementation_inputs": inputs,
               "observation": regular_ref(run, root), "artifacts": []}
    artifacts = Artifacts(root, receipt)
    report = decode(artifacts.read(receipt["observation"]))
    require(report["source_revision"] == source_revision(), "DHT comparison used a different implementation checkout")
    row = evidence.run_records(report, selection)
    artifacts.by_path = evidence.retained_records(artifacts, report, row, selection)
    reference = decode(artifacts.observed(reference_record(report)))
    rust_record = regular_ref(rust_build, root)
    rust = decode(artifacts.read(rust_record))
    receipt.update(reference_fields(root, reference, source, review, tracked))
    projection = evidence.project(artifacts, receipt, report, reference, rust, selection)

    binaries = [original_ref(root, ref) for ref in projection.binaries]
    for ref in binaries:
        check_elf(gate.regular(root, ref["path"]))
    receipt["build"] = {"profile": receipt["profile"], "argv": projection.argv,
                        "toolchain": {"host": projection.host, "rustc": original_ref(root, projection.compiler)},
                        "binaries": binaries, "inputs": [original_ref(root, ref) for ref in projection.inputs],
                        "receipt": rust_record}
    receipt.update(processes=projection.processes, artifacts=[{"path": name, "sha256": digest}
                   for name, digest in sorted(artifacts.by_path.items())])
    validate_build(artifacts, receipt, projection, selection.identity["profile"])
    require(review.implementation_inputs() == inputs and (source is None or gate.tracked_inputs(source) == tracked),
            "sources changed while assembling DHT evidence")
    return export(root, output, [(receipt, review)], record_prefix=selection.record_prefix)
