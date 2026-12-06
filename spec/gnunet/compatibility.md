# Protocol compatibility

## Reference versions

The [machine-readable policy](compatibility-policy.json) records two distinct
upstream inputs:

- The official stable source package is [GNUnet 0.29.0][archive], published
  with a [detached signature][signature]. Release claims about that package
  require evidence tied to the package.
- Reproducible C comparisons use the official [source tag][refs] `v0.29.1`,
  commit `346358e26d4dcc2dc4f51bef5d52dca29c7d8165`. Component comparisons
  against a different revision apply only to their named scope, such as the
  [configuration oracle](../../tests/README.md#official-c-comparisons).

Identify the standards and registry revisions that define the behavior. If the
source tag and stable archive differ, compare their public operations, encodings
and deployment profiles. Update the pin and changed contracts together. Qualify
each affected profile on the release named in the compatibility claim.

## Required external behavior

Preserve network and required public service IPC message identifiers, serialized
fields, encodings, cryptography, authentication, state transitions, flow control,
protocol-defined ordering and public artifacts. Cover the complete capabilities
of the subsystem owners and foundations in [conformance.json](conformance.json),
including relevant failures, cancellation, reconnection, restart and recovery.
Rust APIs must expose the required capabilities with defined errors and lifetimes.

Record differences between specifications and official implementations. Rust
must handle undefined C behavior safely and report failures accurately.

Admission, native writes, remote processing and durable commits are distinct
observations. Interoperability claims require the corresponding unchanged C
participants and actual recorded results.

## Internal design freedom

Rust APIs, object layout, allocation, channels, scheduling, queues, process
topology, plugin registration and private storage formats may differ. Static
typed validators can replace C dynamic plugins; protocol behavior remains the
external requirement. Reproducing C function signatures, internal callbacks,
select loops or helper libraries is not required.

Protocol and service logic ship as Rust. Official C programs and libraries
serve as references and interoperability peers. The product does not provide
a drop-in C ABI, use `libgnunet` as a production backend, or add private wire
modes or migration from earlier Rust state formats.

Rust may change internal retry, batching and scheduling while preserving
protocol timing and observable results. See [architecture](../../ARCHITECTURE.md)
for dependency and resource boundaries.

## Validation and claims

Use the [test guide](../../tests/README.md) for targeted validation and the
[release criteria](external/RELEASE.md) for qualification. Scope claims to
the versions, inputs and operations actually tested.

[archive]: https://ftp.gnu.org/gnu/gnunet/gnunet-0.29.0.tar.gz
[signature]: https://ftp.gnu.org/gnu/gnunet/gnunet-0.29.0.tar.gz.sig
[refs]: https://git.gnunet.org/gnunet/gnunet/refs.html
