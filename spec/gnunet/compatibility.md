# Protocol compatibility

The Rust implementation targets complete interoperability with official GNUnet.
[Implementation status](../../IMPLEMENTATION_STATUS.md) records open gaps.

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

Identify the standards and registry revisions that define the affected behavior.

Check both the official source tags and published stable releases before
qualification. When the source tag differs from the published release, compare
their public operations, encodings and deployment profiles. Qualify each
affected profile on the release named in the compatibility claim. When adopting
a new baseline, update the pin and affected contracts together and requalify
the changed profiles. Results stay bound to the revision, inputs and scope
they actually tested.

## Required external behavior

Preserve network and required public service IPC message identifiers, serialized
fields, encodings, cryptography, authentication, state transitions, flow control,
protocol-defined ordering and public artifacts. Cover the complete capabilities
of the subsystem owners and foundations in [conformance.json](conformance.json),
including relevant failures, cancellation, reconnection, restart and recovery.

A codec or one session covers part of a service or node. Differences between
specifications and official implementations require an explicit policy. Rust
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

Use appropriate Rust ownership, explicit backpressure, bounded memory and safe
cancellation. Keep protocol-defined timing and observable results while allowing
different internal retry, batching and scheduling policies. The shared
[architecture](../../ARCHITECTURE.md) defines dependency and resource boundaries.

## Validation and claims

Use focused checks while implementing capabilities, then the required
interoperability and native-platform profiles. Compile checks, controlled models,
component comparisons and full service execution retain their separate scopes.
Documentation or policy changes do not refresh earlier results.

Internal C function coverage helps locate reference behavior. The
[release criteria](external/RELEASE.md) define required semantic coverage,
performance measurements and evidence.

[archive]: https://ftp.gnu.org/gnu/gnunet/gnunet-0.29.0.tar.gz
[signature]: https://ftp.gnu.org/gnu/gnunet/gnunet-0.29.0.tar.gz.sig
[refs]: https://git.gnunet.org/gnunet/gnunet/refs.html
