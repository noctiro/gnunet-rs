# GNUnet native IDNA profiles

Pure Rust, `no_std`, no allocation, `forbid(unsafe_code)`. Production depends only on the `gnunet-dns` trait. No registry dependency, FFI, locale state, filesystem or DNS access is involved. This package supplies the DNS text backend.

## Public interface

`Backend::new(&mut Workspace, Limits, NativeProfile)` implements the complete DNS text backend. `NativeProfile::Libunistring1_5Unicode18_0` corresponds to the normal reference: libidn2 2.3.8 with its Unicode15.1 TR46/IDNA2008 tables, linked to libunistring1.5 Unicode18.0 properties/NFC. `NativeProfile::Unicode15_1` fixes all properties and NFC to15.1; it has official data/normalization coverage, but is **not** a second independently built C runtime profile.

ToASCII is GNUnet's nontransitional flags25 path (NFC1 | NONTRANSITIONAL8 | unused compatibility ALLOW_UNASSIGNED16). It applies the complete pinned TR46 mapping, NFC, A-label decode/check/roundtrip, IDNA2008 derived validity, ContextJ and native per-label Bidi behavior, with STD3 disabled. In particular, modern Unicode assignments and emoji cannot bypass the fixed lookup tables. Plain ASCII punctuation that the C profile permits remains permitted. ToUnicode flags16 is independently implemented: Punycode/UTF8 decoding, unchanged ordinary label case/NFC, no IDNA validation. Its malformed-label result permits the parser's native raw fallback; resource, capacity and work-borrow failures never permit fallback.

The C lookup path recognizes each ContextO rule identifier but does not execute the ContextO conditions. Its Bidi helper also permits EN/AN mixing and considers a final NSM after punctuation a valid ending. These are preserved in native lookup. `validate_idna2008_label` is a separate, explicit stricter NFC Unicode15.1 label validator implementing RFC5892 ContextJ/ContextO and RFC5893 constraints. Its caller supplies whether another label makes the complete domain a Bidi domain; it is not a complete automatic domain-validation interface.

Native IDNA writes stage in the caller's `Workspace`; the separate NFC helper completely validates scalar values and caller capacity before committing. All public writers preserve the complete output slice on error. Scratch size is exactly **6352bytes**, independent of input size. The byte ceiling is explicit (`Limits::GNUNET=65535`). Native ToASCII permits fewer than255 mapped scalars before normalization. Maximum canonical expansion is4, so1016 scalars suffice; A-label normalization needs at most4×63=252 scratch scalars. Native ASCII output is at most253 bytes without a final root dot,254 with it. ToUnicode permits255 total scalars, each label≤63, at most1020 UTF8 bytes. The NFC helper accepts at most254 input scalars and permits up to4064 output bytes in caller storage, including full-composition exclusions. Table searches are logarithmic; canonical sorting is bounded by1016² moves and Punycode by254² scalar work on an input that will subsequently fail DNS width if oversized. Punycode decoding has no extra temporary input array or allocation.

Input is an explicit UTF8 byte slice **without** a C terminator. Interior NUL is refused; callers holding C-string storage should pass its value before the terminator. The DNS parser separately preserves wire-label NUL octets, and its native-text writer applies the native C-string truncation before this backend. UTF8 and Punycode failures are safe errors. `Error::Native(i32)` is a diagnostic category, not a C ABI/error-priority compatibility promise; the DNS adapter maps every such error to `Malformed`.

## Reproduce the native comparison

Use the exact releases in [data provenance](data/provenance.json), an
unmodified GNUnet build, and the matching libidn2 and libunistring libraries.
Run `python3 crates/gnunet-idna/verify.py --help` for the required source,
library and archive arguments. Choose a new output directory outside the inputs.

To regenerate the tables, run the generator with `--libidn2-source`,
`--ucd15` and `--ucd18`. Use `--check` to compare or `--output` to
write to a separate staging directory. See [upstream mapping](UPSTREAM.md)
for profile differences.
