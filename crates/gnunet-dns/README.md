# GNUnet DNS packet core

This crate implements bounded DNS names, queries, records and packets in pure
Rust. The default `no_std` build requires no allocator. The crate uses no
unsafe code, network I/O or native library FFI.

## Public interface

Callers provide UTC, a byte arena, query and record slots, and work and input
limits. Both parsers expand names with bounded compression, including forward
pointers, and preserve original label bytes. `Packet::parse` copies data into
the arena, so the input can be reused while the packet view is live.
`Packet::parse_borrowed` keeps uncompressed names, raw fields and trailing bytes
in the input and uses the arena only for expanded fields. Its view borrows both
sources. A failed parse clears the slots it filled and publishes no packet.

`Reader::query_borrowed` and `Reader::record_borrowed` apply the same borrowing
rule to individual questions and records. `Reader::BORROWED_RECORD_SCRATCH_BYTES`
bounds the expansion arena for one record. `skip_query` and `skip_opaque_record`
validate wire framing without materializing names or interpreting record data.

With the `alloc` feature, `PacketScratch::with_packet` lends a borrowed view
to a callback. It counts all decoded fields toward the expanded size limit,
even when they stay in the input. Expanded fields use stack space first, then
reusable arena storage capped at one wire packet. Larger expansions use
temporary storage. Impossible section counts are rejected before allocating.

`PacketScratch::with_borrowed_edns_in` lends a borrowed view with EDNS fields.
It uses a caller supplied expansion arena and only allocates metadata slots
when the inline slots are insufficient. The caller controls arena growth and
retry deadlines.

Structured RDATA covers hostname NS/CNAME/PTR/DNAME, SOA, MX, SRV, CERT and URI. All other type/class values and opaque bytes remain lossless, including A, AAAA,
TXT, CAA and unknown types. The library does not impose resolver-specific address
widths or accept a response as authenticated. CAA flags/tag-length and all native
type/certificate constants are available.

Use `Packet::parse_with_edns` to read the original OPT control word and extended
response code in the same pass. The EDNS accessor checks that there is at most
one OPT, in the Additional section with a root owner. It exposes version, flags
and option bytes for caller policy. Use `Opt::encode` to write these fields
without TTL conversion.

`encoded_len`, complete `encode`, standalone typed encoders, `encode_at` and
`duplicate_into` are checked operations. Every encoder error leaves the
entire output unchanged, and append errors preserve the cursor. `pack` explicitly
returns a truncated result when requested, with true emitted counts and TC. All objects are validated before any output commit. Full `encode` never truncates. These raw operations preserve the parsed wire octets. `native_builder_form`
projects native Unicode/raw text through the selected ToASCII backend into an
independent graph; `pack_native` applies that conversion and native per-section
prefix packing. Semantic lookup refusal sets TC and stops the current section;
resource/unavailable/source-projection errors return Err and preserve wire output. It reproduces the C conservative `strlen(ASCII)+2` name prechecks, including root
and early-empty-label cases. `native_size: Option<usize>` is full emitted wire
size when every lookup succeeds, distinct from minimum no-truncation capacity. Native URI projection refuses interior NUL because C-string values cannot retain
it; raw URI encoding remains lossless and neither path imposes UTF8 on URI bytes. Duplicates copy every name and byte payload into independent arena storage.

UTC is always explicit. TTL parsing uses saturating `now + TTL*1e6`; output
floors nonnegative remaining time to seconds. The native never sentinel retains
GNUnet's defined32-bit narrowing (`4154504685`), tested against C output.

Native text conversion uses the explicit `Idna` backend boundary. The companion
`gnunet-idna` crate supplies complete nontransitional ToASCII25 and decode-only
ToUnicode16 profiles using fixed source tables and caller-owned scratch. Select
its Unicode/library profile explicitly; the packet crate has no default ASCII
or browser backend. Native checker preconditions and first-empty-label writer
behavior remain distinct. `Unavailable` and resource errors never permit a raw
fallback. The previously assessed `idna=1.1.0` browser profile accepted emoji
that native lookup rejects and is not used. See the companion crate's provenance
and scoped C comparison for the exact selected runtime profile.

Corrected standard/safety behavior is deliberate: CERT uses the RFC4398 five-byte
header, URI keeps the full RFC7553 target, DNAME serializes its domain name, and
truncation reports true counts. No native padding leakage, CERT fallthrough,
one-past pointer read, logical URI overwrite or C count underflow is reproduced. Readers restore their cursor on error; low-level C partial cursor writes are not
an unsafe compatibility contract. See `UPSTREAM.md` and the external audit.

Use explicit toolchain/cwd/target isolation:

```sh
cd crates/gnunet-dns
cargo test --locked --offline
cargo clippy --all-targets --locked --offline -- -D warnings
```

The153-row C corpus is linked with explicit native-comparison, protocol-correction,
wire-projection and separately composed native-text categories. A separate actual-C oracle covers all
65536 native two-byte hex inputs. No count is a blanket DNS-completeness claim.

Opaque raw RDATA is not inspected, authenticated or relocated. If a type outside
the structured native set embeds compression pointers, blindly changing packet
layout can invalidate those opaque bytes, as with the C API. Callers that forward
such records should preserve the original packet or provide that type grammar. The parser does not turn AD/DNSSEC flag bits into a verification claim.

The `dnssec-crypto` feature supplies `dnssec::crypto::Backend` for callers
validating DNSSEC signatures, DS and NSEC3. The backend verifies RSA, ECDSA,
Ed25519 and Ed448 signatures in fixed storage. Callers supply trust anchors
through their validation flow.
