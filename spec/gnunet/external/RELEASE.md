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
rejects duplicate slots. The report lists verified and pending slots, unresolved
contracts and reviews, and whether the reference source was checked. With no
bundles, all required slots are pending.

On `v*` tags and manual runs with `require-release`, the
[official reference workflow](../../../.github/workflows/official-reference.yml)
runs both C reference origins and checks the original results in the same job.
It uploads the `external-release-conformance` report.

## Semantic inventories

[semantic/fs.json](semantic/fs.json) defines draft FS operations, cases and
profiles in the [semantic inventory format](semantic-inventory.schema.json).
Keep the two FS_PUT layouts distinct despite their shared message ID.
With `GNUNET_REFERENCE_SOURCE`, the checker validates each source citation
and checks the tracked C inputs before and after verification.

[release-lock.json](release-lock.json) binds the requirements, tracked source
survey and semantic inventories. Review owners, active registry assignments
and nonregistry obligations. Reviewed reference-only assignments without a
runtime operation remain in the registry without blocking release.

## Reviewed obligations

In the [review catalog](release-review-catalog.json), retain requirement IDs and
source citations. For a new case, cite the source and map the behavior to its
profile, direction, reference origin and adapter. List the adapter and its
support modules by repository path. The checker reads them from the checkout
and binds their contents to the receipt. Every topology and adapter must be
used by a case. See the [bundle guide](../../../tools/external-contracts/README.md)
for current capture procedures and `pending_evidence_slots` in the checker
report for missing evidence.

## Evidence requirements

The [bundle format](release-evidence.schema.json) includes the requirements
digest in the index and an inline slot binding digest in each receipt. Retain
the build, actor images, configuration, exits and raw artifacts. Declare the
implementation inputs used for each profile, including platform sources,
generated configuration and packaging. Match observed process images by file
content; a shared-cache UUID is insufficient.

Keep files within the bundle. Adapters check frozen receipts and artifacts
without rerunning the profile. Git receipts bind the revision and digest of the
reviewed source survey. Signed release receipts retain the GNU archive, detached
signature, public key and verification log.

Compare codecs and cryptography against independent vectors, including
malformed inputs. Run unmodified C actors against production Rust actors and
observe authentication, replies and payloads. Exercise applicable cancellation,
loss recovery, rekey, reconnect, durable settlement and restart. Release review
also requires platform, Living Standard, non-C, submodule and cross-owner
surveys.

## Native and SDK qualification

Use a release tag or run [Quality](../../../.github/workflows/quality.yml) with
`require-release` to retain the SDK replay files for the candidate.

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
on each image.

Qualify delay-loaded and dynamically opened libraries through their consuming
features. For GNU gettext, verify catalog selection through PROGRAM.
For the shipped [QR scanner](../../../apps/gnunet-qr/README.md), verify PNG
and configured camera input, handler dispatch and camera retirement on cancel.

For FS retrieval, qualify interruption and restart with retained data
separately from the package probes. See the
[reference FS limits](../../../IMPLEMENTATION_STATUS.md#known-limits) for mixed
retrieval.

Run the [FS publish-helper profile](../../../tools/reference/README.md#compare-the-fs-directory-scanner),
including cancellation on closed stdout. Record the extraction provider.

For [automatic sharing](../../../apps/gnunet-auto-share/README.md#persistent-state),
also qualify a readable source on a volume lacking directory synchronization,
with writable state on a durable volume. The publisher must create no state on
the source volume.

Complete [NixOS qualification](../../../platform/linux/nixos/README.md#build-and-qualify),
including both native VM jobs for the candidate commit and the intended
deployment checks.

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
The `peerstore-c-monitor-disconnect` blocker cannot qualify PEERSTORE recovery
or mixed TCP/UDP exchanges. Require a live post-monitor read, graceful service
retirement and clean restart, and rerun both dialers on IPv4 and IPv6.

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

Retain the [local GNS evidence](../../../tools/reference/README.md#compare-local-gns-publication-and-lookup)
for address lookup, PKEY and EDKEY delegation, delayed withdrawal and live
replacement, plus the [direct IPv4 DHT lookup](../../../tools/reference/README.md#compare-gns-resolution-across-dht-peers).
Qualify replacement from restarted inventory, delegation across peers, CORE
routing and recorded paths separately.

On each native service profile, record separate NAMECACHE readback and DHT PUT
interruptions while the NAMESTORE monitor stays connected and idle. Verify that
recovery reads a fresh inventory and reserves new blocks before the next
periodic refresh, with private readback before the public PUT.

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

For STATISTICS, retain the [WATCH](../../../tools/external-contracts/README.md#statistics-watch)
and [database exchange](../../../tools/external-contracts/README.md#statistics-database-exchange)
bundles. On each shipped service profile, verify that a stalled reader leaves
another client usable. Replay duplicate, relative and unknown-flag SET records;
malformed input must leave the file intact. After the last persistent counter
becomes transient, verify file removal on normal stop and an empty restart.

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

For [generic SET](../../../crates/gnunet-set/README.md), exercise empty sets
and refusal of conflicting peer strategies independently of CONSENSUS.
Qualify [RPS](../../../apps/gnunet-service-rps/README.md) with mixed CADET peers
across subgroup cancellation, reconnect and peer retirement. Compare sampling
distributions at equivalent offered load.

For [ABD](../../../crates/gnunet-abd/README.md), exercise direct proofs without
input credentials and check subject-role preservation in singular records and
refusal in unsupported plural profiles. For [SCALARPRODUCT](../../../apps/gnunet-service-scalarproduct/README.md),
qualify ECC empty intersections and identity points, and Paillier multipart
exchange with distinct columns and a matched count below the input count.

For CONVERSATION, qualify the shipped audio providers separately from the
[no-audio comparison](../../../tools/reference/CONVERSATION.md).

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

For [NAT-AUTO](../../../tools/reference/README.md#compare-nat-autoconfiguration),
qualify preview, IPC and file publication for each reference origin. A decoded
reply without the proposed file change verifies IPC only. Qualify default
routing, native discovery and router configuration separately.

Retain both directions of the
[NAT-TEST UDP and TCP comparisons](../../../tools/reference/README.md#compare-direct-nat-tests).
A successful callback followed by the [C exit timeout](../../../IMPLEMENTATION_STATUS.md#known-limits)
verifies delivery only; lifecycle qualification requires natural exit. Qualify
router reachability and connection reversal separately.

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
- **Apple DNS Proxy:** use the verified [macOS unsigned archive](../../../apps/gnunet-service-dns/macos/README.md#unsigned-release-archive)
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

Run the [performance workload](../../../tools/README.md#performance) that
exercises a changed hot path or supports a release claim. Measure the affected
metrics under the same load, build settings and behavior. Use the pinned C
baseline for a comparison with GNUnet C or a named Rust baseline for a Rust
regression check. Check the workload's resource limits.

## Integrity controls

```sh
python3 -B tools/external-contracts/release_tests.py
```

These synthetic tests cover the checker's inventory and evidence rules.
