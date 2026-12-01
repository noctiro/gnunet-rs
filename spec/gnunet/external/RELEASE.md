# External release criteria

The release checker validates external requirements, semantic inventories and
source-bound evidence. Known product gaps are tracked in
[Implementation status](../../../IMPLEMENTATION_STATUS.md).

A full release requires strict conformance for the pinned C comparison revision
and qualification of the applicable native, SDK and performance profiles below.
Claims for the signed stable package require results from that package for the
affected profiles. See the [reference policy](../compatibility.md#reference-versions).
An upstream defect or unavailable native mechanism leaves the affected required
profile open.

## Checker modes

`cargo xtask check-conformance` and `check-external-release` use the canonical
stage2 requirement format. Ordinary mode exits 0 for an internally valid report,
including a pending report. `--strict` exits 0 only after the reference source
is checked and every required review, case and evidence slot is resolved.

Run the release gate with a clean checkout of the pinned C comparison revision
and the [reviewed evidence bundles](#evidence-requirements):

```sh
GNUNET_REFERENCE_SOURCE=/path/to/pinned-gnunet \
cargo xtask check-conformance --strict \
  --evidence-bundle /path/to/watch-bundle \
  --evidence-bundle /path/to/database-bundle
```

Each bundle supplies `index.json` and its own referenced files. The checker
reports their combined coverage and rejects duplicate slots. Without a bundle,
the checked-in index is used by default.

Stage2 preserves the stage1 subsystem, foundation, registry, operation, profile
and case identities, including aliases and zero-use registry entries. Unresolved
review obligations retain their identities, reasons and scope. C helper names,
signatures, queues, scheduler, plugin ABI and process organization do not become
Rust requirements merely by appearing in reference source.

## Production operation entry mapping

[operation-entrypoints.json](operation-entrypoints.json) locates Rust production
entries and official reference sources for a finite set of operation groups.
`present` identifies an entry; it does not certify every message, profile, edge
condition or runtime behavior. Active contrib implementations have a separate
[capability map](proposals/active-contrib-capabilities.json).

Both maps are navigation data. They neither complete the semantic inventory nor
supply runtime, release or semantic-review credit.

## Semantic inventories

[semantic/fs.json](semantic/fs.json) defines draft FS capability contracts, cases,
profiles and registry identities. It covers public artifacts, content trees,
metadata, directories, UBLOCKs, normalization, publication, search, download,
indexing, service IPC, anonymous CORE routing, directed CADET transfers,
migration, persistence, resources and user operations. The fixed content encoding
is AEAD. FS_PUT client and peer layouts remain separate operations despite their
shared message ID.

Operations cite reference source hashes and line anchors; cases and profiles
reference each other. Draft review states and empty evidence slots are pending
obligations, not observed failures or a count of missing functions. The optional
publish-helper profile does not mandate C helper processes; Rust-native metadata
scanning and extraction remain required. A reviewed boundary choice may exclude
that helper profile only while preserving these capabilities.

[semantic-inventory.schema.json](semantic-inventory.schema.json) defines the
closed draft format. `semantic.py` checks references, unique identities,
source-index membership and hashes, case ownership, profile directions and the
registry floor. With `GNUNET_REFERENCE_SOURCE`, it also checks original file
bytes, line anchors and ranges against the tracked-source survey before and
after verification. These integrity checks run no C build or network profile.

[release-lock.json](release-lock.json) binds the requirements, schemas,
inventories and stage1 predecessor. Its independently pinned checksum prevents
removing an extension, reducing the lock or editing source anchors unnoticed.
The checker rejects self-awarded draft-to-reviewed changes. Satisfying an
obligation requires an explicit review model and permitted case/profile/direction
slots; a status string or passing parser cannot establish completeness.

## Reviewed obligations

The checker pins the digest of the [review catalog](release-review-catalog.json).
The catalog binds the stage2 lock and reference revision. New operations cite
the original source, and their cases bind specific profiles, directions and
adapters. A slot can select the signed package pinned in the catalog. Every
topology and adapter must be used by a case.

Add cases alongside the retained requirements. Review retained obligations by
their original IDs. Map required behavior to reviewed cases and evidence slots;
reference-only classifications retain their ID and source basis. Reviews without
matching evidence leave their required slots pending.

The [initial STATISTICS WATCH bundle](../../../tools/external-contracts/README.md#statistics-watch)
has one Linux slot per client-to-service direction for each of the pinned Git
reference and the signed GNU package. The cases cover the first numeric
notification for an exact selector. The report lists unresolved slots under
`pending_evidence_slots`.

The [STATISTICS database exchange](../../../tools/external-contracts/README.md#statistics-database-exchange)
requires four separate slots: each Linux writer-to-reader direction against
the pinned Git reference and the signed GNU package. It checks clean shutdown,
unchanged SET snapshot bytes and recovery of persistent values only.

## Historical input

The original stage1 data files remain under `history/stage1/` because the checker
supports reading that format explicitly:

```sh
python3 -B tools/external-contracts/release.py --historical-stage1
python3 -B tools/external-contracts/release.py --historical-stage1 --strict
```

The first command reports recorded unknowns and pending cases; the strict form
refuses release. Canonical mode rejects a stage1 lock as a downgrade.

## Evidence requirements

[release-evidence.schema.json](release-evidence.schema.json) defines source-bound
receipts. Verification checks actor binaries, compiler/build provenance,
configuration, generated and dependency inputs, implementation/reference maps,
loaded file hashes, exits, raw artifacts and semantic-adapter verdicts. Legacy
C-helper catalogs are excluded from the implementation map; required owner flags
and the external floor remain independently checked. A shared-cache UUID is not
a file-content hash. Each observed process image must match the bytes of a
binary in the build provenance.

Draft cases require catalog review before they can receive evidence. An
existing result is eligible only if its retained artifacts satisfy the reviewed
slot. A reviewed adapter reads frozen artifacts and validates the unchanged
receipt; it cannot run a new profile to evaluate old evidence.
Each receipt must match a reviewed case, profile, direction, reference and
adapter slot. Files resolve only within the receipt's bundle, and indexes
must remain unchanged throughout verification. Schema 1 receipts bind the Git
revision and tracked-source survey. Schema 2 receipts retain the reviewed GNU
archive, detached signature, public key and signature verification log. The
checker matches the pinned archive and signature hashes and derives the source
tree digest from the archive. The WATCH adapter checks the C build and runtime
against that identity and the version in the generated C configuration.
The database exchange checks the same provenance for both daemons and binds
the private socket peers and the separately retained database files.
The verifier runs the checked adapter bytes in an isolated Python process.
Reference C software, generated responses and substitute services cannot stand
in for production Rust behavior.

Each reviewed profile declares the implementation files and directories used
to build and run its actors and ship its packages. Include platform sources,
build settings and packaging inputs when used. Record generated configuration
and other runtime artifacts in the receipt. Changes outside the reviewed input
scope do not invalidate it.

Readiness derives from unresolved reviews, cases, evidence slots, semantic
inventory and actual reference-source checking. Full release also requires
the platform, living-standard, non-C, submodule and cross-owner surveys and
the architecture, resource, interoperability and performance criteria in the
[implementation contract](../architecture.md).

## Native and SDK qualification

Qualify Linux, macOS, Windows and FreeBSD independently against the same
required capability scope using their native mechanisms. A native substitute
must preserve the required public behavior. A deployment profile may omit an
unavailable optional provider when its scope records the omission. A missing
required native capability leaves the affected profile open.

Generate the [desktop archives](../../../tools/xtask/node/README.md#desktop-archives)
on their native runners. The archive check starts the extracted foreground
node, observes retirement, and restarts it with the original identity. It also
uses the shipped ARM and STATISTICS commands and services to exercise on-demand
Unix stream activation, a persistent SET, manager shutdown and recovery from
the original database. Use the candidate package on the target deployment
image to qualify its runtime dependencies, including the Windows runtime
imports.

The desktop workflow also exercises each shipped
[service recipe](../../../tools/xtask/node/README.md#deploy-as-an-operating-system-service)
with isolated installation paths and state. Qualify startup readiness, a
manager-issued stop through retirement and restart with the original peer
identity using the package on the target deployment image. Observe systemd or
SCM readiness status where applicable and collect the node's lifecycle records
on every platform. Keep the `desktop-evidence-*` artifacts and the workflow's
`desktop-candidate.json`. The manifest binds the candidate's Git revision and
the SHA-256 of every required archive and both native probe receipts. Before
signing or distributing the archives, [check the downloaded candidate](../../../tools/xtask/node/README.md#desktop-archives)
against the clean release checkout and the original manifest from the same CI
run. Re-run the lifecycle and activation checks on each intended
[target deployment image](../../../tools/xtask/node/README.md#target-deployment-images)
using that candidate's exact archive and retain the separate deployment receipt
and logs. Validate additional runtime dependencies, SDKs, official C
interoperability and workload performance with their own profiles.

For ARM management, the [Linux official executable comparison](../../../tools/reference/README.md#compare-arm-clients-and-daemons)
exercises private Unix IPC in both C/Rust directions, including managed child
retirement and state recovery. Qualify the applicable native listener and
activation mechanisms on each release target.

For shipped [system DNS providers](../../../adapters/resolver-std/README.md#platforms-and-entry-points),
verify A, AAAA and PTR results through RESOLVER IPC, system search and
split DNS, and cancellation on timeout or disconnect.
The [Linux C/Rust executable comparison](../../../tools/reference/README.md#compare-resolver-hosts-lookups)
checks forward IPv4 and IPv6 hosts-file lookups in both directions.
The desktop archive and deployment checks query the extracted node over
its private RESOLVER endpoint and compare the packaged client's reverse lookup
with the IPC result. Record numeric fallback separately from a positive PTR.

The desktop workflow assembles an [unsigned macOS DNS application](../../../apps/gnunet-service-dns/macos/README.md)
for each supported macOS architecture. Retain the archive and its receipt for
the build record. Qualify the separately provisioned and signed application on
macOS, including extension activation, flow handling and retirement.

For deployments that grant [native NAT reversal](../../../apps/gnunet-node/README.md#nat-reversal),
verify the approved helper identity, a peer reversal through the NAT service,
and child retirement when its interface is removed or the node stops.
The [Linux NAT executable comparison](../../../tools/reference/README.md#compare-nat-registration)
exercises registration and configured address notification on private Unix IPC.
The [NAT-AUTO comparison](../../../tools/reference/README.md#compare-nat-autoconfiguration)
checks a Rust client's preview and persistence against the official C service
with no `upnpc` executable. Native discovery and router configuration require
separate qualification.
The [NAT-TEST direct comparison](../../../tools/reference/README.md#compare-direct-nat-tests)
exercises nonzero-port UDP and TCP challenges in both directions on loopback,
with the Rust NAT daemon supplying local registration. It does not qualify
router reachability or connection reversal.

For [Messenger history](../../../crates/gnunet-messenger-core/ARCHIVE.md),
qualify membership changes beyond the working session, epoch and contact
capacities, publication before slot reuse, and permitted and refused reads
after restart. Verify that a contact shared across rooms remains available
until its last working session is released.
Exercise official local GET and signed peer REQUEST in the applicable C
directions. On Windows, rooted cuts require a local NTFS state directory and
parent that support directory synchronization under the service account.

For application SDKs, build a consumer from the distributed package. Record
the application and extension identities, signing profile and installed SDK
version on the target. Verify official peer interoperability, network changes
and bounded shutdown. Exercise permission revocation for each shipped VPN or
DNS provider.

- Build the [Android Maven ZIP consumer](../../../platform/android/tools/README.md#artifact-checks)
  and install an app using the Maven publication on each supported device
  profile. For image deployments, verify init integration under the product's
  SELinux policy.
- Build the [iOS app and network extensions](../../../tools/ci/ios-sdk-consumer/README.md)
  from the distributed Swift package archive. Run the app lifecycle probe and
  retain its readiness, shutdown and identity persistence receipts. Provision
  the app and extensions on target devices with their own bundle identities.
  Verify Packet Tunnel outbound detours and DNS behavior
  across network changes. For DNS Proxy, qualify managed-profile activation,
  UDP GNUnet DNS client phases, TCP DNS forwarding, upstream recursion exclusion
  and original native flow retirement.
- Build the [OpenHarmony source HAR consumer](../../../platform/openharmony/README.md#package-checks)
  from the distributed artifact. Sign the verified HAP and retain the
  [device lifecycle receipts](../../../platform/openharmony/README.md#signed-consumer-lifecycle)
  for readiness, shutdown and identity persistence. Verify VPN protection and
  native descriptor retirement on each supported API profile. For image
  deployments, verify init integration on the product image. Evaluate
  Huawei HarmonyOS separately with its SDK, signing and devices.

For [HiSpark Taurus Linux](../../../platform/openharmony/system/small-linux/README.md),
build the staged GN target into the product image. Verify the installed init
fragment, ARM executable and non-root service identity. Boot with `/storage`
unavailable to check startup refusal, then qualify ordinary startup, official
peer interoperability, original process retirement and peer identity across reboot.

For a product with DoT tickets enabled, verify full and resumed queries
against a ticket-issuing server for both certificates and raw public keys.
Verify a fresh authentication after ticket rejection and after a change to
the qualified route or its TLSA proof.

## Performance acceptance

Measure representative node workloads, including connection setup, sustained
traffic and idle residency, and include paths affected by hot-path or ownership
changes. Use the pinned C baseline for equivalent interoperability workloads
and a named Rust baseline to measure a Rust change. Define offered load,
required outcomes and resource limits before comparing results, and hold protocol
and security behavior equivalent. Record the build and target settings, latency,
throughput, CPU use, peak and idle memory, and allocation costs. Results must meet
the profile's resource bounds. Explain any accepted regression with its measured
cost and the behavior it enables. Run expensive workloads on suitable CI runners
or dedicated hosts. See the
[performance tools](../../../tools/README.md#performance).

## Integrity controls

```sh
python3 -B tools/external-contracts/release_tests.py
```

These synthetic controls validate the checker, not GNUnet protocol behavior.
They preserve owner, alias and case floors, historical readability and actor
provenance. They reject omitted semantics, source/hash/anchor changes, mismatched
profiles and directions, self-awarded review, draft receipts and canonical
downgrade.
