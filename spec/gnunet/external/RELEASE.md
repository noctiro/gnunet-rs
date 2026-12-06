# External release criteria

A release requires strict conformance against the
[named C reference](../compatibility.md#reference-versions) and qualification of
the applicable native, SDK and performance profiles below. An upstream defect
or unavailable native mechanism leaves the affected requirement open; record
it in [Implementation status](../../../IMPLEMENTATION_STATUS.md).

## Checker modes

Ordinary mode exits 0 for an internally valid report, including a pending
report. `--strict` exits 0 only after the reference source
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
the checked-in index is used by default. Pass `--no-evidence` to evaluate an
explicitly empty evidence set and list its pending slots.

On `v*` tags and manual runs with `require-release`, the
[official reference workflow](../../../.github/workflows/official-reference.yml)
checks both C reference origins and uploads `external-release-conformance`,
including reports with no bundles.

## Production operation entry mapping

[operation-entrypoints.json](operation-entrypoints.json) maps operation groups to
Rust entries and official sources. The [contrib map](proposals/active-contrib-capabilities.json)
covers active contrib implementations. A `present` entry only locates code.

## Semantic inventories

[semantic/fs.json](semantic/fs.json) defines draft FS operations, cases and
profiles in the [semantic inventory format](semantic-inventory.schema.json).
Keep the two FS_PUT layouts distinct despite their shared message ID.
With `GNUNET_REFERENCE_SOURCE`, `semantic.py` verifies the original source bytes
and anchors before and after its inventory checks.

[release-lock.json](release-lock.json) binds the requirements, schemas,
inventories and historical identities, including aliases and zero-use registry
entries. Changes to scope or review status require a catalog review.

## Reviewed obligations

In the [review catalog](release-review-catalog.json), retain requirement IDs and
source citations. For a new case, cite the source and map the behavior to its
profile, direction, reference origin and adapter. Every topology and adapter
must be used by a case. See the [bundle guide](../../../tools/external-contracts/README.md)
for current capture procedures and `pending_evidence_slots` in the checker
report for missing evidence.

## Historical input

Read the stage1 snapshot under `history/stage1/` with:

```sh
python3 -B tools/external-contracts/release.py --historical-stage1
```

Stage1 cannot satisfy strict release checking.

## Evidence requirements

The [evidence schema](release-evidence.schema.json) binds the build, actor
images, configuration, exits and raw artifacts to a reviewed slot. Declare
the implementation inputs used for each profile, including platform sources,
generated configuration and packaging. Match observed process images by file
content; a shared-cache UUID is insufficient.

Keep files within the bundle. Adapters check frozen receipts and artifacts
without rerunning the profile. Schema 1 binds the Git revision and source
survey. Schema 2 retains the signed GNU archive, detached signature, public key
and verification log.

Compare codecs and cryptography against independent vectors, including
malformed inputs. Run unmodified C actors against production Rust actors and
observe authentication, replies and payloads. Exercise applicable cancellation,
loss recovery, rekey, reconnect, durable settlement and restart. Release review
also requires platform, Living Standard, non-C, submodule and cross-owner
surveys.

## Native and SDK qualification

Qualify Linux, macOS, Windows and FreeBSD independently against the same
capability scope using their native mechanisms. Record any unavailable optional
provider in the deployment scope. For a mixed profile, retain both directions
and both reference origins where applicable.

### Desktop and system packages

Verify the [desktop archives](../../../tools/xtask/node/README.md#desktop-archives)
before distribution. Check the same candidate with `check-deployments`, using
one [target deployment image](../../../tools/xtask/node/README.md#target-deployment-images)
per required archive profile. Qualify any additional images separately. Retain
foreground and native service readiness, retirement and same-identity restart.
Observe systemd or SCM readiness where applicable.

Require the [foreground package probes](../../../tools/ci/desktop/README.md)
on each image. For ARM and on-demand activation, use the packaged service
selection with private state and bundled HELLO import disabled. Verify persistent
STATISTICS across activation and restart using the same database. Check that
an invalid GNS import leaves the zone unchanged and the shipped certificate
command emits a loadable PEM pair.

Qualify delay-loaded and dynamically opened libraries through their consuming
features. For GNU gettext, verify catalog selection through PROGRAM.

For FS retrieval, qualify interruption and restart with retained data
separately from the package probes. See the
[reference FS limits](../../../IMPLEMENTATION_STATUS.md#known-limits) for mixed
retrieval.

The [FS publish-helper profile](../../../tools/reference/README.md#compare-the-fs-directory-scanner)
uses the installed helper with the unmodified C scanner. Qualify cancellation
on a closed stdout separately and record the extraction provider.

For [automatic sharing](../../../apps/gnunet-auto-share/README.md#persistent-state),
also qualify a readable source on a volume lacking directory synchronization,
with writable state on a durable volume. The publisher must create no state on
the source volume.

Replay both native [NixOS VM receipts](../../../platform/linux/nixos/README.md#build-and-qualify).
Qualify privileged helpers and interoperability on the intended deployment.

### Storage and naming

For PostgreSQL DATASTORE, NAMECACHE and NAMESTORE, run the
[PostgreSQL CI profile](../../../.github/workflows/quality.yml) with
`GNUNET_TEST_POSTGRES_DSN` pointing to a disposable database. Retain the
transaction settlement and restart results. On each shipped PostgreSQL
deployment, start the installed services with the intended
[connection settings](../../../adapters/postgres-std/README.md). Verify
writer exclusivity, clean retirement and immediate restart, then confirm
DATASTORE records and UIDs, NAMECACHE deletion, and NAMESTORE records and
monitor results through service IPC. Exercise both C/Rust client-to-service
directions with each implementation using its own schema. The
[NAMECACHE upstream startup defect](../../../IMPLEMENTATION_STATUS.md#known-limits)
leaves the C PostgreSQL service direction open.

For SQLite DATASTORE and PEERSTORE, use the installed default and a custom
`FILENAME` under the service account. Verify DATASTORE record selection,
removal and UID recovery, and PEERSTORE replacement, iteration and monitor
results, plus writer contention on each deployment. Retain the
[PEERSTORE recovery evidence](../../../tools/reference/README.md#compare-peerstore-clients-and-services).

For NAMECACHE, exercise lookup, replacement and deletion with the configured
SQLite and flat-file paths on each deployment platform. Verify SQLite commits
before its reply and flat-file state across graceful shutdown. Retain the
[NAMECACHE SQLite evidence](../../../tools/reference/README.md#compare-namecache-clients-and-services)
and qualify flat separately subject to the [C flat lookup defect](../../../IMPLEMENTATION_STATUS.md#known-limits).

For [NAMESTORE SQLite](../../../apps/gnunet-service-namestore/README.md#sqlite),
test the installed default and a custom database filename. With auto-init
disabled, run the offline probe and explicit initialization, then start the
service. Verify commit and monitor results, service restart, exclusion of a
competing maintenance command, and offline reset before restarting. Qualify
both C/Rust IPC directions with each service using its own database; retain the
[NAMESTORE recovery evidence](../../../tools/reference/README.md#compare-namestore-clients-and-services).
For each Rust NAMESTORE backend, reopen a store with a private withdrawal,
let it expire, and verify that retirement preserves live records and restores
label capacity across another restart.

Retain the [local GNS address lookup](../../../tools/reference/README.md#compare-local-gns-publication-and-lookup)
and [direct IPv4 DHT lookup](../../../tools/reference/README.md#compare-gns-resolution-across-dht-peers)
evidence.
Qualify delegation, CORE routing and recorded paths separately.

For ordinary private PKEY and EDKEY delegation, query by the parent
public key and require each exact child key and the corresponding A answer at
a label shared by two different child zones. The Rust service direction also
delays a restarted inventory row and a live monitor row containing a private
relative TTL until after deletion in NAMESTORE. Require an ordinary lookup
confirming absence, no cache write for the old row, an acknowledged local
withdrawal, and no public PUT. For a live
monitor replacement, keep the private record identical in the held and
committed rows and change the public record. Require rejection of the old
row, one acknowledged NAMECACHE write and same-connection readback before the
public PUT, and both records in the local `ANY` result. With NAMECACHE disabled,
require the exact DHT block submitted by the publisher and only the new public
address in the C client's `ANY` result. Qualify replacement from restarted
inventory and delegation across peers separately.

For publisher dependency recovery, keep the NAMESTORE monitor connected
without sending an edit. Interrupt the publisher's NAMECACHE readback, then
exercise a DHT PUT interruption separately. Require a fresh inventory and
newly reserved blocks before an ordinary periodic refresh, and confirm that
the private projection is still read back before the public PUT. Record the
dependency fault and observed recovery for each native service profile.

For [GNS publication reservations](../../../adapters/zonemaster-std/README.md),
exercise the installed publisher under its normal service identity. Reserve
blocks, restart using the same ledger with an earlier test clock, and verify
that the publisher uses higher expirations for the same storage keys. Cover
first start with a missing managed directory and refusal to seal if the
ledger cannot provide the native directory barrier.

For GNS expiry recovery, run the installed Rust service under its normal
identity with a persistent checkpoint on each supported native filesystem
profile. After observing expiry, restart and present the same signed block
with an earlier test clock. Verify that the expired answer does not return.
Exercise startup refusal on a profile that cannot provide the naming barrier
separately from successful recovery.

For DHT DATACACHE, retain the SQL and native IPC results for SQLite and the
PostgreSQL profile against a disposable database. Start the installed service
with each [database selector](../../../apps/gnunet-service-dht/README.md#datacache),
including SQLite in both memory and temporary-storage modes. Verify exact
lookups over local IPC and between peers, approximate peer lookups,
cancellation without a late reply, and an empty cache after restart. For
temporary SQLite, verify retirement of the original temporary database.
Retain the [SQLite cache and IPv4 peer restart evidence](../../../tools/reference/README.md#compare-dht-commands-and-peers).
For PostgreSQL, verify routing during a database outage and cache recovery on
reconnect.
Qualify the CORE carrier and recorded-route cases separately. Record any
affected C reply behavior separately from a successful Rust cache run.

### Services and peers

For ARM, retain [explicit lifecycle and on-demand activation evidence](../../../tools/reference/README.md#compare-arm-clients-and-daemons).
Qualify native listeners and installed activation on each target.

Qualify PILS on each native release target. Address changes through real
communicators, transport identity replacement and long-idle HELLO renewal
are separate from the [private Unix comparison](../../../tools/reference/README.md#compare-pils-clients-and-services).
Retain the macOS and FreeBSD native IPC evidence separately from Linux. Qualify
mixed peer reachability, NAT reversal and withdrawal during pending validation
separately from packaged loopback publication.

For CORE, qualify remote peer monitoring, application delivery, key exchange
and carrier traffic on actual mixed nodes in addition to
[local self delivery](../../../tools/external-contracts/README.md#core-self-delivery).

For routed TRANSPORT, run the [private three-node profile](../../../tools/reference/DV.md)
with independently deployed and colocated Rust relays. Retain bidirectional
CORE traffic and two-hop route observations with only adjacent HELLOs loaded.
Qualify mixed C/Rust relay directions separately on the pinned reference inputs.

For CONSENSUS, qualify mixed C/Rust grading, full-transfer SET, peer identity
and sequential reuse of a global session ID. See the
[C grading limit](../../../IMPLEMENTATION_STATUS.md#known-limits).

For SECRETSHARING, retain the [singleton comparison](../../../tools/reference/SS_SINGLETON.md)
for both reference origins. For reverse decryption, pass a valid share bound to
the C daemon's configured peer and verify exact plaintext with its unchanged
CONSENSUS and SET services. For cooperative decryption, verify SET/CADET reaches
the peers named by the raw public keys and compare each participant's plaintext
or quorum failure. Reverse generation depends on the
[upstream fixes](../../../IMPLEMENTATION_STATUS.md#known-limits).

For [CADET discovery](../../../adapters/cadet-std/README.md#discovery), use a
peer beyond the publisher's direct neighbors. Observe the signed HELLO and
recorded DHT route before checking whether CADET admits a valid first hop.
Check refresh and retirement of pending writes separately from opening an
encrypted channel. Mixed CADET discovery requires the
[C DHT-key fix](../../../IMPLEMENTATION_STATUS.md#known-limits).

For shipped [system DNS providers](../../../adapters/resolver-std/README.md#platforms-and-entry-points),
verify A, AAAA and PTR results through RESOLVER IPC, system search and
split DNS, and cancellation on timeout or disconnect.
Retain the [RESOLVER bundles](../../../tools/external-contracts/README.md#resolver-lookups).
For the desktop archive and deployment, check the packaged client's IPv4 and
IPv6 reverse lookups against IPC results. Record numeric fallback separately.

For DNS interception IPC, retain the [C pre-resolution client comparison](../../../tools/reference/README.md#compare-the-dns-pre-resolution-client)
for both reference origins. Qualify the reverse direction after the
[C daemon helper launch fix](../../../IMPLEMENTATION_STATUS.md#known-limits).

For the [Linux DNS helper](../../../adapters/dns-service-std/README.md#linux-interception-policy),
exercise ordinary IPv4 DNS with strict reverse-path checking in a private
network namespace and a reverse route through a different interface. Verify
that the reply reaches the application, the effective check on the original TUN
is loose, and `all`, `default` and unrelated interface values stay unchanged
through startup and shutdown. Verify that retiring the TUN discards its setting.
With two isolated network namespaces sharing `/run`, verify that both helpers
can run concurrently. Within one namespace, a second helper using a different
TUN name must refuse the routing lease without changing the first helper's
routes or firewall rules. After the first helper exits, verify that another
helper can acquire that namespace's lease.

For deployments that grant [native NAT reversal](../../../apps/gnunet-node/README.md#nat-reversal),
verify the approved helper identity, a peer reversal through the NAT service,
and child retirement when its interface is removed or the node stops.
Retain the [NAT registration evidence](../../../tools/reference/README.md#compare-nat-registration).
The [NAT-AUTO comparison](../../../tools/reference/README.md#compare-nat-autoconfiguration)
checks a Rust client's preview and persistence against the official C service
with no `upnpc` executable. Over an explicit route to the Rust service, check
the changed and unchanged proposals in the official C API callback. Qualify
the C command's publication only when the file
contains the proposed value and preserves all other settings; a decoded reply
with an unchanged file covers IPC only. Keep the two reference sources separate.
Default routing, native discovery and router configuration require their own evidence.
The [NAT-TEST direct comparison](../../../tools/reference/README.md#compare-direct-nat-tests)
exercises nonzero-port UDP and TCP challenges in both directions in a
loopback-only Linux network namespace, with the Rust NAT daemon supplying
local registration. A successful challenge
callback followed by a [known C exit timeout](../../../IMPLEMENTATION_STATUS.md#known-limits)
can satisfy the CI delivery checks. C-client lifecycle qualification requires
natural exit; cleanup by the harness cannot satisfy it. Router reachability and
connection reversal require separate evidence.

For [Messenger history](../../../crates/gnunet-messenger-core/ARCHIVE.md),
qualify membership changes beyond the working session, epoch and contact
capacities, publication before slot reuse, and permitted and refused reads
after restart. Verify that a contact shared across rooms remains available
until its last working session is released.
Exercise official local GET and signed peer REQUEST in the applicable C
directions. On Windows, rooted cuts require a local NTFS state directory and
parent that support directory synchronization under the service account.

For DoT tickets, verify full and resumed queries with certificates and raw
public keys. Require fresh authentication after ticket rejection or a change to
the route or its TLSA proof.

### Application SDKs

Build a consumer from each distributed package. Retain CI receipts, their
original digests and linked build and lifecycle artifacts. Record app and
extension identities, signing profile and installed SDK version. Test official
peer interoperability, network changes and bounded shutdown.

In listening mode, match the initial listener inventory to the configured
transports and bound addresses, including multiple listeners on one transport
where supported. In outbound TCP mode, check dialing, an empty listener
inventory and local IPC. For embedded GNS, check signed and empty answers,
cancellation, shutdown with active lookups and official GNS IPC clients on
supported targets.

Revoke permissions for each VPN or DNS provider. Delay VPN setting or packet
submission beyond its deadline and check that it never reaches the native API.
An install returning after retirement must remove its settings without
publishing readiness.

- **Android:** [Replay the Maven consumer evidence](../../../platform/android/tools/README.md#replay-the-ci-evidence)
  and install the archive-linked app on each supported device profile. Qualify
  init integration under the product image's SELinux policy.
- **Apple node:** [Replay the Swift package evidence](../../../tools/ci/sdk-consumers/apple/README.md#replay-the-ci-evidence)
  and verify the declared minimum OS and all target links, including both Mac
  architectures. Run the [signed lifecycle probe](../../../tools/ci/sdk-consumers/apple/README.md#run-the-signed-device-app)
  on iPhone, iPad, Apple Vision Pro and Apple TV. Qualify
  [multiple-window and compatibility mode](../../../tools/ci/sdk-consumers/apple/README.md#check-multiple-windows-and-compatibility-mode)
  separately. For Packet Tunnel, test outbound detours, DNS after network
  changes, device-wide tvOS deployment and the shared startup deadline for
  upstream preparation and settings installation. Qualify the Developer ID
  extension if distributed.
- **Apple DNS Proxy:** retain the [macOS application build receipts](../../../apps/gnunet-service-dns/macos/README.md)
  and qualify signed deployments on macOS, iOS, iPadOS and visionOS. Test each
  shipped activation scope, startup from signed configuration, UDP client
  phases, recursion exclusion and flow retirement. Use device-wide deployment
  for Shared iPad and verify behavior across a user switch. Run the
  [site-local TCP cases](../../../tests/native-fixtures/apple-dns/README.md#route-and-failure-cases)
  on each platform and record which routes the OS exposed. Also verify that a
  pending app binding holds all dials until its interface arrives, within the
  original open deadline; a binding arriving during preparation must win.
  Reject conflicting observations and unavailable URL zones even when a default
  is configured. Open failure or expiry before open must produce no upstream
  connection, and upstream failure must report an error to any open app direction.
- **watchOS:** qualify the [standalone GNS consumer](../../../tools/ci/sdk-consumers/apple/README.md#run-the-watch-app)
  with both device ABI links and a simulator run. On a signed physical watch,
  compare deployed official C and Rust REST services over HTTPS with and
  without the paired phone, including empty answers and cancellation.
- **OpenHarmony:** verify the [source HAR consumer](../../../platform/openharmony/README.md#package-checks)
  and retain the [signed device evidence](../../../platform/openharmony/README.md#signed-consumer-lifecycle)
  from the verified HAP. Check VPN protection and native descriptor retirement
  on each supported API profile, and init integration for image deployments.
  Qualify Huawei HarmonyOS separately with its SDK, signing and devices.

For [HiSpark Taurus Linux](../../../platform/openharmony/system/small-linux/README.md),
build the staged GN target into the product image. Verify the installed init
fragment, ARM executable and non-root service identity. Boot with `/storage`
unavailable to check startup refusal, then qualify ordinary startup, official
peer interoperability, original process retirement and peer identity across reboot.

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

These synthetic tests cover the checker's inventory and evidence rules.
