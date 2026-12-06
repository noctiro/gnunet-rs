"""Fixture and receipt rules for the installed recursive FS downloader."""

import hashlib
import re


LOG = "fs-tree.log"
OBSERVATION = "FS_TREE_OBSERVATION "
CHILD = "nested"
CONTENTS = {
    "top.txt": b"top-level packaged download\n",
    f"{CHILD}/child.txt": b"nested packaged download\n",
}
EXTRACTION = "album"
ROOT_INDEX = {"plain": EXTRACTION, "sibling": f"{EXTRACTION}.gnd", "inside": f"{EXTRACTION}/.gnd"}
NESTED_INDEX = f"{CHILD}.gnd"
CHK = re.compile(r"gnunet://fs/chk/(?:[0-9A-HJKMNP-TV-Z]{103}\.){2}[1-9][0-9]{0,19}")
SHA256 = re.compile(r"[0-9a-f]{64}")


def validate(row):
    if row.keys() != {"root_uri", "nested_uri", "outputs"}:
        raise ValueError("invalid recursive FS observation")
    root, nested = row["root_uri"], row["nested_uri"]
    if (not all(isinstance(uri, str) and CHK.fullmatch(uri) for uri in (root, nested))
            or root == nested):
        raise ValueError("expected separate root and nested CHK publications")
    outputs = row["outputs"]
    if not isinstance(outputs, dict) or outputs.keys() != ROOT_INDEX.keys():
        raise ValueError("missing plain, sibling or in-tree recursive FS layout")
    plain = outputs["plain"]
    expected_indices = {ROOT_INDEX["plain"], CHILD}
    if (not isinstance(plain, dict) or plain.keys() != expected_indices
            or not all(isinstance(digest, str) and SHA256.fullmatch(digest) for digest in plain.values())
            or plain[ROOT_INDEX["plain"]] == plain[CHILD]):
        raise ValueError("plain FS downloads did not produce just the root and nested index files")
    members = {
        EXTRACTION: None,
        f"{EXTRACTION}/{CHILD}": None,
        f"{EXTRACTION}/{NESTED_INDEX}": plain[CHILD],
        **{f"{EXTRACTION}/{file}": hashlib.sha256(data).hexdigest() for file, data in CONTENTS.items()},
    }
    for case in ("sibling", "inside"):
        if outputs[case] != {ROOT_INDEX[case]: plain[ROOT_INDEX["plain"]], **members}:
            raise ValueError(f"recursive FS {case} layout differs from the published tree")
    return {"root_index_sha256": plain[ROOT_INDEX["plain"]], "nested_index_sha256": plain[CHILD]}
