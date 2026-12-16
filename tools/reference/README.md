# Official C reference programs

Build and run official GNUnet programs for component and interoperability
comparisons. The [compatibility policy](../../spec/gnunet/compatibility.md#reference-versions)
selects the two reference sources; fixtures with their own pin document it in
their guide. Run comparisons from a clean checkout and give each run a fresh
output directory.

## Build prerequisites

Linux requires a C compiler, Make, Git, Python with venv, curl, pkg-config,
gettext and development libraries for ltdl, unistring, SQLite, curl, gcrypt, GMP,
GnuTLS and IDN2. The reference workflows define the package setup for
[Linux](../../.github/workflows/official-reference.yml) and
[macOS and FreeBSD](../../.github/workflows/official-reference-native.yml).

`bootstrap_dependencies.py` pins and verifies its dependency archives, builds
private libraries and, by default, creates a Meson/Ninja environment from the
[hash-pinned wheel requirements](requirements-build.txt). On macOS, existing
Homebrew libraries may supply the remaining headers and libraries. Compiler
probes require the host's normal read-only system access.

On FreeBSD, supply existing native Meson and Ninja with `--meson` and
`--ninja`, and make GNU `gmake` available on `PATH`. Pass the same tool paths
to `build_reference.py` in place of the `venv/bin` paths below.

## Build the reference programs

Use new directories for each build:

```sh
mkdir -p target
gnunet_ref=$(mktemp -d "$PWD/target/reference.XXXXXX")
python3 -B tools/reference/bootstrap_dependencies.py --output "$gnunet_ref/deps" --jobs 4
python3 -B tools/reference/checkout.py --submodules "$gnunet_ref/source"
python3 -B tools/reference/build_reference.py --source "$gnunet_ref/source" --output "$gnunet_ref/build" --prefix "$gnunet_ref/prefix" --deps-prefix "$gnunet_ref/deps/prefix" --meson "$gnunet_ref/deps/venv/bin/meson" --ninja "$gnunet_ref/deps/venv/bin/ninja" --jobs 4
```

The checkout verifies the policy tag against its pinned commit. Component
checks that do not need submodules can omit `--submodules`. For a fixture
with an independent pin, pass its full commit with `--revision`.
Set `CPPFLAGS` and `LDFLAGS` when using a non-default native dependency prefix.
The builder selects normal Meson targets and retains source, configuration,
compiler, library and executable identities in `build-result.json`.

### Signed GNU package

For package qualification, supply the archive, detached signature and
`release-key.asc` in one directory. Use `build_reference.py --print-target`
with `archive`, `signature` or `signing-key` to obtain the pinned input URLs.
This path requires GnuPG and Python with `tarfile.data_filter` (Python 3.12 or
a version with the extraction filter backported).

```sh
python3 -B tools/reference/build_reference.py --published-inputs "$published_inputs" \
  --output "$gnunet_ref/published-build" --prefix "$gnunet_ref/published-prefix" \
  --deps-prefix "$gnunet_ref/deps/prefix" --meson "$gnunet_ref/deps/venv/bin/meson" \
  --ninja "$gnunet_ref/deps/venv/bin/ninja" --jobs 1
```

Both origins accept the same profile flags, including `--with-all` for
nonexperimental profiles. Pass the matching origin and build receipt to the
runner. CI also compares the signed package on release tags and manual Quality
runs with `require-release` enabled.

To reproduce a CI comparison, pass `--profile NAME` to both `build` and
`compare` in [daemon_suite.py](../ci/reference/daemon_suite.py).
Regular CI runs the interoperability cases and checks their outcomes in the
same job. For release verification, use `build --record-build NAME` for the
reviewed profile and `compare --retain-evidence` to collect executable images.
See [Release acceptance](../../spec/gnunet/external/RELEASE.md) for candidate reports
and standalone replay.

## Compare STATISTICS clients and services

```sh
GNUNET_REFERENCE_BUILD="$gnunet_ref/build/build-result.json" \
cargo xtask verify daemon-reference
```

This requires a receipt from the pinned Git build. It builds `gnunet-statistics`,
`gnunet-cli` and `gnunet-service-statistics` with the STATISTICS command
feature and passes Cargo's reported executables to `statistics_daemons.py`. The
smaller `cargo xtask verify reference` group performs component comparisons.

CI reuses the native WATCH service and client when `GNUNET_WATCH_SERVICE` and
`GNUNET_WATCH_CLIENT` point to their executables under
`$GNUNET_WATCH_RUST_BUILD/target/debug`. Then only `gnunet-cli` is built in that
Cargo target directory.

The daemon runner checks GET, SET and numeric WATCH updates in both directions,
relative updates, persistent restart and cross-loading official SET dumps. It
compares the standalone Rust `gnunet-statistics` absolute SET
and quiet selector GET with the C service and client. The grouped
`gnunet-cli statistics` supplies the JSON and relative-update comparisons.
Direct harness invocations supply `--rust-statistics`, `--rust-client` and
`--rust-service` for the three Rust binaries.
`--normal-only` excludes the malformed-message and unknown-type
diagnostic profiles. Persistent and transient values have separate restart
expectations. A diagnostic timeout or intentional kill cannot satisfy a normal
service-exit requirement.

On Linux, add `--capture-linux-images` to a direct `statistics_daemons.py` run to
capture mapped executables at readiness and retirement. Read the separate
`linux_image_capture` status for capture failures and actors that did not
have a live image observation.

See the [initial WATCH profile](../external-contracts/README.md#statistics-watch)
for Linux capture and bundle assembly in both directions. To use a signed
package receipt with `statistics_daemons.py`, select `--watch-initial` or
`--normal-only`.

To check Unix and loopback TCP listeners, run each client against the other
implementation's daemon:

```sh
python3 -B tools/reference/statistics_runtime.py \
  --reference "$gnunet_ref/build/build-result.json" --expect-origin pinned \
  --direction C-to-Rust --rust-service target/debug/gnunet-service-statistics \
  --output target/statistics-listeners/C-to-Rust
python3 -B tools/reference/statistics_runtime.py \
  --reference "$gnunet_ref/build/build-result.json" --expect-origin pinned \
  --direction Rust-to-C --rust-statistics target/debug/gnunet-statistics \
  --output target/statistics-listeners/Rust-to-C
```

Use `--expect-origin published` with the signed package build receipt. Each
direction exchanges values across Unix and TCP, both when the daemon binds
and when it inherits nonconsecutive listening descriptors. Separate cases
cover TCP ACL denial, XDG configuration discovery, long Unix paths and restart
without a database. An unavailable IPv6 loopback is recorded as skipped. See
[public-owner comparisons](STATISTICS_PUBLIC_OWNER.md) for callback/API scenarios
and [clock/MQ comparisons](statistics-clock/README.md) for controlled timing and
partial-write cases.

## Compare ARM clients and daemons

Add `--with-arm` to the reference build to stage the official
`gnunet-arm` and `gnunet-service-arm` in the same prefix. The Linux official
daemon CI job builds the Rust CLI, daemon and `gnunet-arm-spawn-helper`, then
runs `arm_daemons.py` with those programs and the native Rust STATISTICS daemon.

```sh
python3 -B tools/reference/arm_daemons.py \
  --reference "$gnunet_ref/build/build-result.json" \
  --rust-client target/debug/gnunet-arm --rust-service target/debug/gnunet-service-arm \
  --rust-helper target/debug/gnunet-arm-spawn-helper \
  --rust-statistics target/debug/gnunet-service-statistics \
  --output target/arm-reference/new-run
```

On private Unix sockets, each CLI lists and controls STATISTICS under the other ARM
daemon, and shuts down the daemon with a child still running. The runner checks
the child executable and parent using Linux peer credentials and procfs, observes
process retirement with pidfds, and verifies persistent STATISTICS across both
child and ARM restarts.

Run `arm_activation.py` with the same inputs and add
`--rust-statistics-client` pointing at the native `gnunet-statistics` binary.
Each direction lists STATISTICS as dormant, then uses the other implementation's
STATISTICS client to trigger the ARM-owned listener. The runner observes the same
Linux listening inode in the managed child, stores a persistent value, and reads
it on the first request after restarting ARM. The Linux comparison is separate
from the native installation checks on each release target.

Add `--capture-startup-failures` to also retain raw observations under
`startup-failures/`. The two clients request an unconfigured service from the
other implementation's manager, then use a STATISTICS GET to activate the
original dormant listener and observe child retirement on shutdown. The CLIs
and daemons also run directly with absent configuration paths in private
environments. Use `--capture-linux-images` to retain the ARM managers and STATISTICS
children at readiness and retirement.

## Compare NAT registration

Add `--with-nat` to the reference build to stage the official
`gnunet-nat` and `gnunet-service-nat`. Run on Linux:

```sh
python3 -B tools/reference/nat_daemons.py \
  --reference "$gnunet_ref/build/build-result.json" \
  --rust-client target/debug/gnunet-nat --rust-service target/debug/gnunet-service-nat \
  --output target/nat-reference/new-run
```

The default profile registers an explicit IPv4 loopback binding over private
Unix IPC. Run again with `--comparison-profile nat_ipv6` to register `[::1]`
with IPv6 TCP listening disabled. Both directions check the `HOLE_EXTERNAL`
announcement, its withdrawal at shutdown, and its return after restart.

The Linux CI comparison retains both Cargo logs, the official C build receipt,
and live images of the monitor and both daemon epochs in each direction. The
one-shot client is checked for normal exit without registration; it has no live
image capture. To collect the same candidate artifacts directly, pass
`--capture-linux-images`, `--rust-client-build-log` and `--rust-service-build-log`
with the two single-target Cargo JSON logs. Verify a retained comparison with
`python3 -B tools/ci/reference/nat_result.py --output target/nat-reference/new-run --origin pinned`.
Use `--origin published` for the signed package and `--comparison-profile nat_ipv6`
for an IPv6 run. Candidate validation is separate from
[release review](../../spec/gnunet/external/RELEASE.md).

## Compare NAT autoconfiguration

Add `--with-nat-auto` to the reference build, then run both clients and services
on private Linux sockets:

```sh
python3 -B tools/reference/nat_auto.py \
  --reference "$gnunet_ref/build/build-result.json" \
  --rust-client target/debug/gnunet-nat-auto --rust-service target/debug/gnunet-service-nat-auto \
  --output target/nat-auto-reference/new-run
```

With no `upnpc` on the search path, the Rust client must preview the C service's
`ENABLE_UPNP = NO` proposal, write only that change, and leave the file untouched
on a repeat. In the reverse direction, the official C callers reach the Rust
service through an explicit `[nat]` endpoint. The runner builds a
[C caller](nat_auto_client.c) against the reference libraries and checks the
configuration returned to its callback: only `ENABLE_UPNP = YES` when initially
disabled, and no changed values when already enabled. The stock C CLI must
also decode a successful reply. Its preview must leave the file intact;
`--write` may change only `ENABLE_UPNP`. An untouched file is recorded as
`not-published`. See the
[default-route and C publication limits](../../IMPLEMENTATION_STATUS.md#nat).

## Compare direct NAT tests

Add `--with-nat-test` to the reference build to stage the C
`gnunet-nat-auto` client and `gnunet-nat-server` challenge server. Run on Linux
with the three Rust programs:

```sh
sh tools/ci/reference/with-private-network.sh nat_test python3 -B tools/reference/nat_test.py \
  --reference "$gnunet_ref/build/build-result.json" \
  --rust-client target/debug/gnunet-nat-auto \
  --rust-service target/debug/gnunet-nat-server \
  --rust-nat target/debug/gnunet-service-nat \
  --output target/nat-test-reference/new-run
```

Each client uses the other implementation's challenge server at `127.0.0.1`
and registers with the same Rust NAT service. Use the loopback namespace
because the clients bind wildcard ports. The C client uses terminal stdout
to retain its challenge callback even if it hangs. The runner records a timeout
after that callback as `blocked` (nonzero exit) only once cleanup succeeds.
See the [release criteria](../../spec/gnunet/external/RELEASE.md) for the
distinction between delivery and natural exit.

## Compare HELLO behavior

Follow the [HELLO oracle instructions](../../crates/gnunet-hello/README.md#reference-checks)
to compare Rust with the normal and deterministic official C builds.

## Compare RESOLVER lookups

Add `--with-resolver` to the reference build to stage the official
`gnunet-resolver` and `gnunet-service-resolver`. Run on Linux:

```sh
sh tools/ci/reference/with-private-network.sh resolver \
  python3 -B tools/reference/resolver_daemons.py --private-dns \
  --reference "$gnunet_ref/build/build-result.json" \
  --rust-client target/debug/gnunet-resolver --rust-service target/debug/gnunet-service-resolver \
  --output target/resolver-reference/new-run
```

The Linux wrapper uses passwordless sudo to create private mount and network
namespaces, mount the [hosts](../ci/reference/resolver.hosts) and resolver
files read-only, and enable loopback. It runs the comparison as the original
user. To run only forward lookups, call the Python command directly without
`--private-dns`. The hosts file must contain a nonnumeric alias for each family
beyond the CLI's built-in loopback names. See [RESOLVER evidence](../external-contracts/README.md#resolver-lookups)
for the assertions and capture steps.

## Compare local GNS publication and lookup

Build the Linux reference with `--with-gns` or `--with-all`. The
[runner](gns_daemons.py) uses private Unix sockets and a loopback namespace;
select `--case C-to-Rust` or `--case Rust-to-C` for one direction.

- Private address lookup: NAMESTORE receives A and AAAA records, a local ego
  lookup with `NO_DHT` confirms their NAMECACHE projection, and the other
  implementation's CLI resolves the same addresses by zone key. The daemon
  suite's `gns_local` profile stops here.
- Delegation: `--qualify-gns-local` adds `gns_local_delegation`. The lookup
  starts at the parent public key and verifies the exact PKEY and EDKEY child
  keys and each child's distinct A answer at the shared leaf label.
- Withdrawal: in C-to-Rust, a relay delays a private relative-TTL row from
  restarted inventory or a live monitor while NAMESTORE deletes its label.
  The old row writes nothing; the withdrawal produces one acknowledged
  NAMECACHE write, an empty local lookup and no DHT PUT.
- Replacement and retry: change only the public AAAA in a held mixed row.
  Reject the old row, acknowledge one NAMECACHE write and read it back on the
  same connection before the public PUT. Local `ANY` returns both records;
  the exact submitted DHT block yields only the new AAAA to the C caller with
  NAMECACHE disabled. A dropped readback must preserve the NAMESTORE monitor
  and trigger a fresh inventory and cache connection.

## Compare GNS resolution across DHT peers

The same runner uses `--case peer-C-to-Rust` and `--case peer-Rust-to-C` for
two direct IPv4 DHT nodes. The publisher imports private A and public AAAA
records in one group. The C node offers the Rust node's signed HELLO and
sends a TEST GET that Rust must observe. ZONEMASTER then publishes the public
block over that route, while local GNS returns both records.

Before ZONEMASTER stops, the requester must observe a network PUT matching
an exact submitted block. Repeated publications may change the expiration
and signature but must use the same derived key. The requester then restarts
its heap DHT and runs GNS with NAMECACHE disabled. A lookup
must miss before the HELLO offer and the route probe are repeated. The source
must see the remote GET. The requester's RESULT and monitor must agree on
an exact block submitted before restart, with no new PUT during either lookup
phase. Its ordinary `ANY` lookup must return only the public AAAA.

For each direction, `peer-wire.json` retains the DHT frames, relay connection
IDs and lookup phases. The `gns-direct-ipv4-dht/` bundles in the
[release evidence artifact](../external-contracts/README.md#release-evidence)
also include both requester lifetimes, the build receipts and command output.

## Compare DHT commands and peers

The Linux daemon suite uses `--with-dht` (or `--with-all`) to build the four
official DHT commands, DHT and PILS services, and the heap, SQLite and block
plugins.
For each direction, the clients use the other implementation's DHT service
over Unix IPC. PILS supplies that service's identity. The
[runner](dht_daemons.py) requires the loopback-only network namespace created
by `tools/ci/reference/with-private-network.sh dht` because the C IP underlay
binds a wildcard socket.

The case reads the public HELLO URL and observes a cache miss after a PUT
requesting 17 replicas. It then stores a TEST block at the allowed limit of
16 and reads back its visible text using a Unicode spelling of the same raw key.
It checks the key, type and expiration on the PUT notification and requires
normal process shutdown.

The SQLite cases run each client against the other daemon in both memory and
temporary modes. They check an exact TEST block lookup, restart DHT with the
same configuration and identity, require a miss, then store and retrieve a
block again. The temporary cases also check that the original SQLite backing
file is retired. CI checks the retained exact-key GET transcripts, the
restarted listener's monitor and HELLO, and the configuration and database
identity against the original comparison and its reference build manifest.
These cases do not cover approximate queries or explicit cancellation.
To run a subset, pass repeatable `--case` options to the same runner, for
example `--case C-to-Rust-sqlite-temporary`.

The two-node case starts one C node and one Rust node with separate PILS
identities, heap caches and IPC directories. Each uses the other implementation's
CLI and publishes a different TEST block while isolated. After both remote
misses, the Rust HELLO command submits the Rust node's signed IPv4 URL to the
C service. Both nodes must read the other's value after the offer. These values
can arrive as queued PUTs. For each direction the runner then publishes a fresh
block, confirms the other daemon receives that peer PUT, and restarts only the
recipient with its original identity and endpoint. After a cache miss and a new
HELLO offer, the publisher's monitor must see the fresh GET. The requester must
read the exact TEST block and see the corresponding monitor response. This
exercises PUT, GET and RESULT traffic in both directions over direct IPv4 UDP.
The C node does not advertise its IP endpoint; bootstrap is C to Rust and the
case does not record routes.

## Compare PILS clients and services

Build the official reference with `--with-pils` or `--with-all`. On Linux,
macOS and FreeBSD, run the public C API caller against the Rust service and
the native Rust client against the C service. Set `TMPDIR` to a short native
path such as `/tmp` on Linux and FreeBSD or `/private/tmp` on macOS. Each
direction uses a fresh private peer key and checks the PID and UID of the
connected Unix socket peer.
The client verifies the announced peer's signature, matches both the ECDH and
DHKEM secrets, and checks that the next HELLO contains the submitted TCP and UDP
URIs for IPv4 and IPv6. The runner checks the peer independently with
`gnunet-pils -1`. After the feeding client exits, a fresh session must receive
the same peer and all four URIs.
After a graceful daemon restart, a fresh session must receive the original
peer with an empty address set. The configuration and key file stay unchanged.

```sh
cargo build --locked -p gnunet-service-pils --bin gnunet-service-pils
cargo build --locked -p gnunet-pils-cli --bin gnunet-pils
cargo build --locked -p gnunet-pils-host --features local-key --example pils-client
python3 -B tools/reference/pils_daemons.py \
  --reference "$gnunet_ref/build/build-result.json" --expect-origin pinned \
  --rust-client target/debug/examples/pils-client --rust-service target/debug/gnunet-service-pils \
  --rust-identity target/debug/gnunet-pils --output target/reference-daemons/pils-pinned
```

## Compare local CORE delivery

Build the official reference with `--with-core` or `--with-all`. Run on Linux:

```sh
mkdir -p target/reference-daemons
cargo build --locked -p gnunet-service-core --bin gnunet-service-core \
  --message-format=json-render-diagnostics > target/reference-daemons/core-service.jsonl
cargo build --locked -p gnunet-core-client-host --example native-core-probe \
  --message-format=json-render-diagnostics > target/reference-daemons/core-client.jsonl
python3 -B tools/reference/core_daemons.py \
  --reference "$gnunet_ref/build/build-result.json" --expect-origin pinned \
  --service-build-log target/reference-daemons/core-service.jsonl \
  --client-build-log target/reference-daemons/core-client.jsonl \
  --rust-service target/debug/gnunet-service-core \
  --rust-client target/debug/examples/native-core-probe \
  --output target/reference-daemons/core-pinned
```

The runner builds the C caller against the public CORE API and retains its build
receipt separately from the upstream executables. See [CORE self delivery](../external-contracts/README.md#core-self-delivery)
for the assertions and image capture. Use the [peer profile](#compare-direct-peers)
for remote and encrypted carrier traffic.

## Compare direct peers

For performance measurements, use the
[peer benchmarks](../performance/README.md#direct-peer-comparison). They
accept `--with-peer-tcp` or `--with-peer-udp` builds.

Use the same private Meson, Ninja and dependency prefix prepared above:

```sh
transport=tcp  # or udp
python3 -B tools/reference/build_reference.py "--with-peer-$transport" \
  --source "$gnunet_ref/source" --output "$gnunet_ref/$transport-build" \
  --prefix "$gnunet_ref/$transport-prefix" --deps-prefix "$gnunet_ref/deps/prefix" \
  --meson "$gnunet_ref/deps/venv/bin/meson" --ninja "$gnunet_ref/deps/venv/bin/ninja" --jobs 1
```

The raw QUIC diagnostic needs the experimental upstream target and a private
libquiche build. On Linux with Rust, a C compiler, CMake, Clang and libclang available:

```sh
python3 -B tools/reference/quiche_provider.py --output "$gnunet_ref/quiche" --jobs 1
python3 -B tools/reference/build_reference.py --with-peer-quic --build-type release \
  --quiche-provider "$gnunet_ref/quiche/quiche-result.json" --source "$gnunet_ref/source" \
  --output "$gnunet_ref/quic-build" --prefix "$gnunet_ref/quic-prefix" --deps-prefix "$gnunet_ref/deps/prefix" \
  --meson "$gnunet_ref/deps/venv/bin/meson" --ninja "$gnunet_ref/deps/venv/bin/ninja" --jobs 1
```

The build receipt binds the selected provider and verifies the communicator's
loader resolution in the staged prefix. `--with-all` leaves this profile
opt-in for builds without libquiche.
Pass that receipt to [the direct peer runner](../performance/compare/peer.py)
with `--transport quic` when investigating the
[QUIC interoperability limits](../../IMPLEMENTATION_STATUS.md#quic-and-http3).

For the signed package, use `--published-inputs` instead of `--source` and new
output and prefix directories. Pass the build receipt and its corresponding
origin to the Linux comparison:

```sh
python3 -B tools/ci/reference/daemon_suite.py build --profile "peer_$transport" \
  --target-dir target/daemon-reference-build --build-logs target/reference-daemons/peer-logs
python3 -B tools/ci/reference/daemon_suite.py compare --profile "peer_$transport" --origin pinned \
  --reference "$gnunet_ref/$transport-build/build-result.json" \
  --build-logs target/reference-daemons/peer-logs --output target/reference-daemons/peers
```

Run as a non-root Linux user with access to the private network wrapper.
The C build supplies the selected communicator, CORE
and supporting services. Both profiles reuse the Rust `gnunet-node` and
`gnunet-hello` builds. Each address family is tested with each side as the sole
dialer. Two official CORE API clients check the exact payload in each direction.
TCP records the directed circuit and its socket owners. UDP records the original
socket bindings before and after delivery, together with the signed HELLO and
process artifacts. For release verification, add `--record-build "peer_$transport"`
to the Rust build command and `--retain-evidence` to `compare`.

## Compare DATASTORE clients and services

Build the official reference with `--with-datastore` or `--with-all`. On Linux:

```sh
cargo build --locked -p gnunet-datastore-command -p gnunet-service-datastore
python3 -B tools/reference/datastore_daemons.py \
  --reference "$gnunet_ref/build/build-result.json" --expect-origin pinned \
  --rust-client target/debug/gnunet-datastore --rust-service target/debug/gnunet-service-datastore \
  --output target/reference-daemons/datastore-pinned
```

Each CLI uses the other implementation's SQLite service over private Unix IPC.
The runner checks byte-for-byte backups before insertion, after inserting two
records, and after restarting the same service. Each service uses its own
configured database file. Official STATISTICS remains active across the two C
DATASTORE starts.

## Compare PEERSTORE clients and services

Build the official reference with `--with-peerstore` or `--with-all`. On Linux,
each public client uses the other implementation's normal daemon over a private
Unix socket:

```sh
cargo build --locked -p gnunet-service-peerstore --bin gnunet-service-peerstore
cargo build --locked -p gnunet-peerstore-client-host --example peerstore-client
python3 -B tools/reference/peerstore_daemons.py \
  --reference "$gnunet_ref/build/build-result.json" --expect-origin pinned \
  --rust-client target/debug/examples/peerstore-client --rust-service target/debug/gnunet-service-peerstore \
  --output target/reference-daemons/peerstore-pinned
```

Each client stores and reads back an initial value. A monitor on a dedicated
connection receives the exact initial record, grants one NEXT and waits for
SYNC. The probe then replaces the record from another connection, requires
the successful commit and the exact live notification, and closes the monitor.
It reads the replacement by iteration before and after a graceful daemon
restart. Both daemons use SQLite with separate private files. The runner checks
the configured database inode across restart and socket removal after shutdown.

On the pinned `v0.29.1` source, `peerstore-c-monitor-disconnect` identifies
the C service's `SIGSEGV` immediately after a successful Rust monitor close,
or on requested shutdown after a mixed TCP or UDP exchange. The standalone
runner reopens the same database and checks the replacement even after the
crash. It cannot credit the pre-restart read or a graceful first stop. The
runner returns nonzero with `blocked` only if the remaining checks and cleanup
succeed. Routine CI distinguishes this from failure; [release acceptance](../../spec/gnunet/external/RELEASE.md)
still requires a clean run.

## Compare NAMECACHE clients and services

Build the official reference with `--with-namecache` or `--with-all`. Run on Linux:

```sh
cargo build --locked -p gnunet-service-namecache
cargo build --locked -p gnunet-namecache-client-host --example namecache-client
python3 -B tools/reference/namecache_daemons.py \
  --reference "$gnunet_ref/build/build-result.json" --expect-origin pinned \
  --rust-client target/debug/examples/namecache-client --rust-service target/debug/gnunet-service-namecache \
  --output target/reference-daemons/namecache-pinned
```

Each public client uses the other implementation's SQLite daemon over private
Unix IPC. The C probe creates two signed blocks for the same query with
increasing expiration. The runner checks the initial miss, exact signed hits,
replacement across restart, and a miss after deletion and a second restart.
The Rust client corroborates misses on the Rust service because the C API also
returns a null result for an invalid signature. Each service uses its own
database; the runner holds that file open and checks that all three daemon
epochs reopen the same inode.

## Compare NAMESTORE clients and services

Build the official reference with `--with-namestore` or `--with-all`. On Linux,
run both directions using the installed program targets:

```sh
cargo build --locked -p gnunet-cli --no-default-features --features namestore,identity \
  --bin gnunet-namestore --bin gnunet-identity
cargo build --locked -p gnunet-service-namestore -p gnunet-service-identity
python3 -B tools/reference/namestore_daemons.py \
  --reference "$gnunet_ref/build/build-result.json" --expect-origin pinned \
  --rust-client target/debug/gnunet-namestore --rust-service target/debug/gnunet-service-namestore \
  --rust-identity-cli target/debug/gnunet-identity --rust-identity-service target/debug/gnunet-service-identity \
  --output target/reference-daemons/namestore-pinned
```

Each client creates a zone through its own IDENTITY service, then adds, lists
and deletes private A records through the other implementation's NAMESTORE
service. Both services restart in place; the client must recover the same
zone and see exactly the retained records. Each implementation keeps its own
storage. This profile uses private Unix IPC and does not exercise GNS
publication or peer lookups.

## Compare the DNS pre-resolution client

Build the official reference with `--with-dns-caller` or `--with-all`. On Linux,
the [runner](dns_daemons.py) links its caller to official `libgnunetdns` and
registers it with the normal Rust service over Unix IPC. The caller answers an
IPv4 DNS query at the pre-resolution phase. The runner matches its callback's
transaction ID and exact A record against the checksummed reply on the service's
helper pipe, verifies the reversed addresses and ports, and checks that shutdown
closes the helper and removes the Unix listener.

```sh
cargo build --locked -p gnunet-service-dns --bin gnunet-service-dns
sh tools/ci/reference/with-private-network.sh dns_caller python3 -B tools/reference/dns_daemons.py \
  --reference "$gnunet_ref/build/build-result.json" --expect-origin pinned \
  --rust-service target/debug/gnunet-service-dns --output target/reference-daemons/dns-caller-pinned
```

The wrapper creates a loopback-only namespace and drops privileges before
starting the runner. A fixture relays the real helper framing over a private
Unix socket; kernel capture and delivery are separate release checks. The
[upstream helper launch defect](../../IMPLEMENTATION_STATUS.md#dns-interception)
blocks the Rust-client to C-service direction.

## Compare direct FS publication metadata

Build the official reference with `--with-fs-metadata` or `--with-all`. The Linux
[runner](fs_metadata.py) uses the installed Rust `gnunet-publish -u` with native
IDENTITY and SQLite DATASTORE over private Unix sockets. Its official C reader
gets the KSK and SKS records through `libgnunetdatastore`, checks their signatures
and encrypted target URIs, then decodes their compressed v2 metadata through
`libgnunetfs`. It checks the different treatment of duplicate normalized filenames
in the two records. This case covers Rust publication to a C reader; C publication,
FS search, content transfers and peer routing are separate checks.

For release evidence, supply the native Cargo JSON logs for all four Rust
participants to capture the original Unix sockets and executable images.

## Compare the FS directory scanner

Build the official reference with `--with-fs-directory-scanner` or
`--with-all`. The [runner](fs_directory_scanner.py) stages the Rust helper at
the official libexec path in a private prefix. The C scanner must report
completion and return the expected tree, including skipped children, empty
directories and each file's metadata. The profile uses Rust's native extraction
for the HTML fixture and separately checks helper exit when its stdout is closed.
It does not start a peer or require GNU libextractor.

A nested tree exceeds the helper's depth limit. The C API probe must receive
the directory progress and one `INTERNAL_ERROR`, then abort without returning
a partial tree. A separate run of the same installed Rust helper on the same
tree retains its stdout and requires exactly one empty ERROR frame after the
progress. The C API reports the same callback on EOF, so these are distinct
wire and API observations.

Linux CI uses `--observe-exec` to check the C caller and its Rust child at
kernel process stops, including their arguments, exit status, signal sender,
and the official libraries mapped by the caller. `--capture-images` performs
the same checks and keeps the mapped files for offline release verification.

```sh
cargo build --locked -p gnunet-helper-fs-publish
python3 -B tools/reference/fs_directory_scanner.py \
  --reference "$gnunet_ref/build/build-result.json" \
  --rust-helper target/debug/gnunet-helper-fs-publish \
  --output target/reference-daemons/fs-directory-scanner
```

## Other profiles

| Profile | Guide |
| --- | --- |
| Conversation | [Build and compare the C caller and Rust callee](CONVERSATION.md) |
| Consensus public API | [CONSENSUS](CONSENSUS.md) |
| DV peer observations | [DV](DV.md) |
| DNS packet projections | [DNS packet observer](dns/README.md) |
| SecretSharing singleton | [C client generates, encrypts and decrypts with empty and explicit local rosters](SS_SINGLETON.md) |
| Accepted streams | [Stream fixtures](accepted-stream/README.md) |
| Service descriptor exhaustion | [EMFILE fixtures](service_emfile/README.md) |

### Multi-node process budgets

Run the DV and four-participant CONSENSUS topologies in a disposable Linux guest
with cgroup v2, systemd 250 or later and a user service manager. Stage the
binaries and configuration inside the guest before starting the topology. Start
the controller directly as the main process of one transient service:

```sh
systemd-run --user --unit="gnunet-reference-$(date +%s)" --same-dir --service-type=exec \
  --wait --pipe --collect \
  -p CPUQuota=200% -p MemoryMax=2G -p MemorySwapMax=0 -p TasksMax=128 \
  -p RuntimeMaxSec=260s -p TimeoutStopSec=8s -p ExitType=main -p KillMode=control-group \
  -p Restart=no -p SendSIGKILL=yes -p OOMPolicy=kill \
  python3 -B tools/reference/dv_private.py \
  --manifest /ABS/manifest.json --output /ABS/new-evidence --middle c --execute
```

The runner checks the kernel's CPU, memory, swap and task limits, and the user
manager's lifetime and stop policy, before starting children. The manager stops
the entire cgroup if the controller exits. Keep the original protocol deadlines
and the consuming child waits in the controller so a stop or incomplete cleanup
counts as a failed run. If the guest itself hangs, discard it before another run.

## Reference differences

An unknown message can leave the C STATISTICS client's `needs_continue` set
and prevent soft shutdown; the runner records that diagnostic separately.
See [public-owner differences](STATISTICS_PUBLIC_OWNER.md#reference-differences)
for WATCH persistence and other client behavior.

## Results and cleanup

Keep logs, receipts and transcripts under `target/`. Check the run report for
the comparison and cleanup results. Evidence tools that fingerprint source
inputs require a tracked checkout.

## Compare bandwidth accounting

Supply one successful pinned Git build receipt and one signed GNU package
receipt from the commands above. This check does not start a service or change
traffic policy. It compares the public C API against the Rust rate and
caller-clocked accounting implementations.

```sh
cargo build --locked -p gnunet-resources --example bandwidth_reference
python3 -B tools/reference/bandwidth_compare.py \
  --rust target/debug/examples/bandwidth_reference \
  --pinned "$gnunet_ref/build/build-result.json" \
  --published "$gnunet_ref/published-build/build-result.json" \
  --output "$gnunet_ref/bandwidth-comparison"
```

The output directory must be new. The runner retains each probe's stdout and
stderr and returns failure on a provenance error, unsuccessful probe, or
byte-for-byte mismatch. The C driver is test-only. Arithmetic at unsupported
boundaries is covered separately by the Rust package tests.
