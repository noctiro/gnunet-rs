# Upstream Cargo license texts

These files cover locked crates that omit the upstream license from their
published archives. The release collector verifies the upstream revision
recorded in the Cargo package before using a copy. `NOTICE` and `COPYRIGHT`
are included for attribution but do not replace license text.

For packages that supply license text only in `LICENSES/`, staging requires a
nonempty regular `<identifier>.txt` for every declared license and exception,
including both alternatives of `OR`. A missing text, symlink (including
`LICENSES` itself), non-directory `LICENSES` or unsupported
expression stops staging. Check the named package archive before changing
the collection rule. Root license files and explicit `license-file` entries
remain independent sources.

| Source | File |
| --- | --- |
| JPXL 0.3.0, commit `1e2004aa0672259279cc24a52d4b8e264f675b77`, root `LICENSE` | [JPXL-MIT.txt](JPXL-MIT.txt) |
| objc2 and its companion crates, root `LICENSE.md` at the revisions listed in the [collector](../src/licenses.rs) | [objc2-MIT.md](objc2-MIT.md) |
