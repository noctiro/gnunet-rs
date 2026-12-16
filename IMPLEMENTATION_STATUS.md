# Implementation status

Check the affected operation and direction before planning a mixed deployment
or a C comparison. The [reference versions](spec/gnunet/compatibility.md#reference-versions)
distinguish the signed archive from the Git tag. A finding for one version
does not establish the behavior of the other.

## Known limits

| Area | Limits |
| --- | --- |
| Connectivity | [NAT](#nat), [TRANSPORT, TCP and UDP](#transport-tcp-and-udp), [QUIC and HTTP/3](#quic-and-http3) |
| Peer discovery and routing | [PILS, HELLO and PEERSTORE](#pils-hello-and-peerstore), [CADET](#cadet), [DHT and REGEX](#dht-and-regex) |
| Files and naming | [File sharing](#file-sharing), [NAMECACHE](#namecache), [NAMESTORE and GNS](#namestore-and-gns) |
| Network services | [DNS interception](#dns-interception), [VPN, EXIT and PT](#vpn-exit-and-pt) |
| Multi-party operations | [SET, CONSENSUS and REVOCATION](#set-consensus-and-revocation), [Secret sharing](#secret-sharing) |
| Utilities | [Base32](#base32) |
| Applications and deployment | [Messenger and OpenID Connect](#messenger-and-openid-connect), [Statistics and testing](#statistics-and-testing), [Platform support](#platform-support) |

### NAT

- **NAT-AUTO client routing (upstream C).** The `0.29.0` and `v0.29.1` C
  clients send the configuration request to `nat`. Explicitly pointing a
  private C client's `[nat]` endpoint at `nat-auto` exercises the official
  request and response. Default routing requires the C client to select
  `nat-auto`.
- **NAT-AUTO proposal publication (upstream C).** Both `0.29.0` and `v0.29.1`
  deserialize proposal values into a fresh configuration without setting its
  dirty flag. The C client checks this flag and skips display and `--write`
  even when `[nat]` has changes. It must check the proposed values instead.
- **NAT wildcard loopback registration (upstream C).** The `0.29.0` and
  `v0.29.1` C NAT daemons drop IPv4 and IPv6 loopback candidates for wildcard
  registrations even with `RETURN_LOCAL_ADDRESSES=YES`. A wildcard registration
  needs C to honor that option; a registration bound explicitly to loopback
  avoids this filter.
  [IPv4 filter](https://git.gnunet.org/gnunet/gnunet/file/src/service/nat/gnunet-service-nat.c.html#l721),
  [IPv6 filter](https://git.gnunet.org/gnunet/gnunet/file/src/service/nat/gnunet-service-nat.c.html#l768)
- **NAT-TEST listener discovery (upstream C).** The `0.29.0` and `v0.29.1` C
  servers read `[nat-server]`, but their installed defaults and clients use
  `[gnunet-nat-server]`. Testing with the C server currently requires
  configuring its listener at the same endpoint the client uses. Default
  deployment requires the C server to read the installed service section.
- **NAT-TEST reversal (upstream C).** The `0.29.0` and `v0.29.1` C callers'
  `PORT=0` path registers no bound address and sends a zero reversal
  challenge, which the reversal helper rejects as a port. The C caller must
  register its actual binding and send a nonzero challenge before the
  C-caller to Rust-server reversal path can be qualified. In the opposite
  direction, the C server's `try_anat` queues registration and reversal on
  a fresh NAT connection and immediately destroys its message queue. The
  C server must retain the connection through dispatch before the Rust-caller
  to C-server reversal path can be qualified.
- **NAT-TEST client exit (upstream C).** In `0.29.0` and `v0.29.1`,
  `test_report_cb` clears the active test handle before cleanup can stop
  its listener and NAT registration. A direct TCP or UDP challenge callback
  does not establish that the command exited. The C client must retire the
  test after the callback before its process lifecycle can be qualified.

### TRANSPORT, TCP and UDP

- **Uncorked windowed CORE traffic from C (upstream C).** In `v0.29.1`, a C sender
  can stop soliciting application messages when its encrypted queue reaches
  four entries during TCP flow control. In C-to-C loopback trials, TRANSPORT
  returns `SEND_OK` credits and all handed-off DATA is acknowledged, but the
  next request remains queued. Credit return does not call `GSC_SESSIONS_solicit`.
  Resume qualification when C rechecks pending requests as the queue drains;
  verify 512-byte DATA at window 8 and 8,192-byte DATA at window 16 through
  warmup and load with `--cork off`. [Bounded corking](tools/performance/README.md#direct-peer-comparison)
  does not qualify uncorked traffic. A deadline alone does not identify this condition.
  [C session scheduling](https://git.gnunet.org/gnunet/gnunet/file/src/service/core/gnunet-service-core_sessions.c.html#l480)
- **TRANSPORT HELLO address withdrawal (upstream C).** In `0.29.0` and
  `v0.29.1`, C TRANSPORT adds canonical address URIs to its HELLO builder
  but deletes the communicator's raw address string. Communicator disconnect
  frees its registrations without updating the published set. Withdrawal
  through C TRANSPORT, including from Rust communicators, requires C to
  remove the canonical URI when its last owner leaves and republish the set.
- **TCP IPv6 link-local dialing (upstream C).** The `0.29.0` and `v0.29.1`
  C communicators clear the zone for numeric IPv6 destinations and reject
  link-local CREATE without it. C-initiated dialing requires the communicator
  to select and apply a trusted local interface before connecting.
  [C link-local dial guard](https://git.gnunet.org/gnunet/gnunet/file/src/service/transport/gnunet-communicator-tcp.c.html#l3583)
- **UDP IPv6 discovery across different interface indices (wire format).**
  The official beacon signs the sender's native sockaddr; verification uses
  the receiver's local index. A receiver cannot verify a beacon when the
  indices differ. A wildcard listener can use an exact authenticated route or
  a current verified discovery lease. For independent initiation without a
  verifiable beacon, configure a scoped listener.
  [UDP route rules](adapters/udp-communicator-std/API.md#datagram-and-driver-ownership)
- **UDP IPv6 discovery transmission (upstream C).** In `0.29.0` and `v0.29.1`,
  C schedules a beacon only for interface entries with an IPv4 broadcast
  destination. A C sender must schedule IPv6 entries on their native multicast
  interfaces before C-to-Rust discovery can be qualified. This does not
  resolve the signed index mismatch.
  [C interface scan](https://git.gnunet.org/gnunet/gnunet/file/src/service/transport/gnunet-communicator-udp.c.html#l3785)
- **UDP IPv6 link-local dialing and replies (upstream C).** In `v0.29.1`,
  C CREATE leaves the destination scope at zero; the C return-path handler
  also converts the native source to text and reparses it without its scope.
  Both directions need C to preserve or select a usable local scope before
  sending. Queue labels can stay unchanged.
  [C address parser](https://git.gnunet.org/gnunet/gnunet/file/src/service/transport/gnunet-communicator-udp.c.html#l2382) ·
  [C return-path handler](https://git.gnunet.org/gnunet/gnunet/file/src/service/transport/gnunet-communicator-udp.c.html#l2552)

### QUIC and HTTP/3

- **QUIC and HTTP/3 IPv6 link-local on wildcard listeners.** An explicitly
  scoped bind supports same-link peers. A wildcard listener needs Quinn to
  carry the original packet's local interface from UDP receive through the
  connection path to UDP send. Wildcard initiation also needs a trusted local
  interface for the scope-free CREATE address. Scoped listeners support an
  explicit dial source and currently accept only link-local peer addresses.
  [Native address rules](adapters/quic-communicator-std/README.md#native-nat)
- **QUIC and HTTP/3 link-local dials (upstream C).** In `v0.29.1`, C parses the
  numeric destination for CREATE with `inet_pton` and leaves `sin6_scope_id`
  zero. For C-initiated link-local connections, C must select an interface
  locally and apply it to the destination sockaddr.
- **QUIC and HTTP/3 multi-port publication through C NAT (upstream C).** In
  `0.29.0` and `v0.29.1`, `check_notify_client` fills an observation's zero port
  on the first matching binding and reuses it for later bindings of that family.
  C NAT must project ADD and REMOVE independently onto every registered port
  to advertise all portable Rust listeners. Rust NAT projects each registered
  binding separately.
- **Raw QUIC split frames (upstream C).** In `v0.29.1`, `recv_from_streams`
  treats each stream read as complete GNUnet frames. A receiver running C
  drops frames split across reads in either dial direction. C must retain
  incomplete frames across reads before these exchanges can be qualified.
- **Raw QUIC handshake and reply path (upstream C).** In `v0.29.1`, `mq_init`
  passes `quic-<address>:<port>` as TLS SNI, which Rustls rejects on a C dial.
  When C accepts a connection, `sock_read` never registers the reply queue
  needed for TRANSPORT validation and CORE traffic. C must use valid or absent
  SNI and register an accept-side queue once it knows the peer identity.
- **HTTP/3 server ALPN (upstream C).** In `v0.29.1`, the C communicator offers
  `h3` as a client but does not configure it as a server. The Rust client
  requires negotiated `h3`, including on loopback. C must configure `h3` on its
  server session before qualifying Rust-initiated HTTP/3.

### PILS, HELLO and PEERSTORE

- **PILS after idle uptime (upstream C).** A C service in `0.29.0` or `v0.29.1`
  replays its last HELLO even after its two-day expiration. New clients cannot
  obtain their identity until C receives an address feed that republishes it.
  The C service must renew the retained HELLO to qualify long-idle connections.
- **HELLO export with a new expiration (upstream C).** In `0.29.0` and
  `v0.29.1`, `gnunet-hello --export-hello --expiration TIME` selects the
  binary output callback when URL output is requested and the URL callback
  when `--binary` is set. Matching the requested format in a C CLI comparison
  requires the C tool to select the corresponding callback.
- **PEERSTORE monitor disconnect (upstream C).** The `v0.29.1` service can
  crash while releasing the last monitor. Rust-to-C reads after monitor
  closure, clean restart and mixed TCP/UDP shutdown in both dialing directions
  require a fixed official C release. Service-led shutdown with a live
  [performance monitor](tools/performance/README.md#read-the-results) does
  not qualify client-led closure of the last monitor. Rerun
  the affected comparisons after pinning an official release with corrected
  monitor-list traversal; require normal shutdown on both sides.
  [C disconnect handling](https://git.gnunet.org/gnunet/gnunet/file/src/service/peerstore/gnunet-service-peerstore.c.html#l1208)

### CADET

- **CADET routed HELLO discovery (upstream C).** In `0.29.0` and `v0.29.1`,
  the C CADET service zero-pads the peer identity for its DHT PUT and GET.
  The DHT block plugin derives SHA-512 of the identity. A routed PUT with the
  padded key is rejected, and an exact GET for the padded key misses HELLOs
  published at the derived key. Mixed CADET discovery through the DHT requires
  C CADET to use the DHT key for both operations.
  [C block key](https://git.gnunet.org/gnunet/gnunet/file/src/plugin/dht/plugin_block_dht.c.html#l238)
- **CADET encrypted channels (upstream C).** The `0.29.0` and `v0.29.1` C
  receivers select the wrong header tag, invert the next-header success check
  and include the detached payload tag in the ciphertext length. Encrypted
  traffic to the C receiver requires all three fixes. This also blocks
  bidirectional Messenger, Conversation and VPN/EXIT exchanges with C peers.

### DHT and REGEX

- **DHT IP-only peer bootstrap and recorded routes (upstream C).** In
  `0.29.0` and `v0.29.1`, C collects its IP underlay addresses but returns
  the HELLO provided by PILS without them. A peer cannot bootstrap from that C node's URL
  alone. C can accept a Rust node's IPv4 HELLO, but its address parser splits
  IPv6 literals at the first colon. C must publish its endpoint and parse
  bracketed IPv6 addresses. For recorded routes, the C IP plugin prefixes
  datagrams with the configured key's identity while DHT signs with the
  derived PILS key. A receiver cannot verify that hop until C uses the same
  active identity for the datagram and its signature.
  [Direct IP underlay](adapters/dht-std/API.md#direct-ip-composition-and-own-hello)
- **DHT monitor selectors (upstream C).** The `0.29.0` and `v0.29.1` C
  daemons ignore event flags, skip matching exact keys and compare monitor
  STOP flags without decoding them. Filtered subscriptions against C require
  the daemon to honor the selectors and remove the matching registration.
  [C monitor dispatch](https://git.gnunet.org/gnunet/gnunet/file/src/service/dht/gnunet-service-dht_clients.c.html#l1735)
- **DHT approximate cache replies (upstream C).** For an approximate GET that
  requests a type other than DHT_HELLO, the selected C daemon can reply to a
  cache hit with the actual block key in the query-key field. A reverse lookup
  waiting on the original query key cannot correlate that reply.
  [C cache reply](https://git.gnunet.org/gnunet/gnunet/file/src/service/dht/gnunet-service-dht_neighbours.c.html#l2430)
- **REGEX announcements with multiple accepting records (upstream C).** The
  announcement iterator cancels the previous pending PILS signature when it
  reaches another accepting record. Only the last requested signature can
  produce a REGEX_ACCEPT block in that pass.

### File sharing

- **FS retrieval (upstream C).** Downloads use inconsistent AEAD lengths and
  tag offsets. Search can misread plaintext metadata lengths, stop before later
  DATASTORE rows, attach a continuation to the wrong query or repeatedly send
  the same SKS continuation after reconnect. The CORE GET checker rejects
  serialized UBLOCK Bloom hints because it counts the nonce as filter bytes.
  [FS source contract](crates/gnunet-fs/UPSTREAM.md#content-block-and-bounded-tree-format) ·
  [GAP wire behavior](adapters/fs-std/API.md#serving-and-routing)
- **FS recursive SKS retrieval (upstream C).** In `0.29.0` and `v0.29.1`,
  the C downloader passes recursive SKS entries to a size accessor that accepts
  only CHK or LOC and asserts on other types. A C downloader must resolve the
  namespace entry before starting the child transfer.
  [C recursive download](https://git.gnunet.org/gnunet/gnunet/file/src/service/fs/fs_download.c.html#l992)

### NAMECACHE

- **NAMECACHE flat-file lookup (upstream C).** The `0.29.0` and `v0.29.1`
  flat plugins store a `FlatFileEntry` in the query map but pass the entry's
  address as an encrypted block on a hit. A Rust client cannot qualify hits
  against the C flat service until the plugin returns the wrapped block.
  [C lookup](https://git.gnunet.org/gnunet/gnunet/file/src/plugin/namecache/plugin_namecache_flat.c.html#l359)
- **NAMECACHE PostgreSQL startup (upstream C).** The `0.29.0` and `v0.29.1`
  plugins prepare statements against `namecache.ns096blocks`, but the
  installed `namecache-0001.sql` creates `datacache.ns096blocks`.
  Qualification against a C PostgreSQL service requires the plugin and
  schema installer to agree. The Rust PostgreSQL service is independent.

### NAMESTORE and GNS

- **NAMESTORE apex nicknames (upstream C).** C drops ordinary apex NICK records
  before persistence and from apex reads. Supplemental copies at other labels
  rewrite the original flags and expiration.
  [Command reference](apps/gnunet-cli/commands.md#namestore-administration)
- **NAMESTORE reverse misses and editor replies (upstream C).** The C client
  asserts on the service's keyless reverse-lookup miss and rejects an absent
  previous editor hint. The C service serializes editor-cancel failures with
  a 16-bit conversion into a 32-bit field.
  [C client](https://git.gnunet.org/gnunet/gnunet/file/src/service/namestore/namestore_api.c.html#l524) ·
  [C editor cancel](https://git.gnunet.org/gnunet/gnunet/file/src/service/namestore/gnunet-service-namestore.c.html#l1491)
- **GNS withdrawal without prior state.** Replacing a cached block requires
  the original publisher nonce ledger and a higher expiration value. A block
  at the maximum cannot be superseded. Following UTC rollback, a resolver
  cannot infer an earlier expiry from the signed block alone if the exact
  witness was evicted or had never been committed before the stop.
  [Publisher ledger](adapters/zonemaster-std/README.md#durable-nonce-configuration) ·
  [Resolver checkpoint](adapters/gns-service-std/API.md#expiry-checkpoint)
- **GNS withdrawal of private-only labels (upstream C).** In `0.29.0` and
  `v0.29.1`, C NAMESTORE computes a deletion floor after omitting private
  records, so a fresh publisher inventory cannot reconstruct the withdrawal.
  C ZONEMASTER also omits maintenance records and skips empty updates.
  Recovery with a C NAMESTORE needs a durable withdrawal in inventory and
  monitor streams; a C publisher must consume it and replace the cached block.
  [C deletion floor](https://git.gnunet.org/gnunet/gnunet/file/src/service/namestore/gnunet-service-namestore.c.html#l1697) ·
  [C monitor callback](https://git.gnunet.org/gnunet/gnunet/file/src/service/zonemaster/gnunet-service-zonemaster.c.html#l1268)
- **GNS2DNS security records and delegation URI import (upstream C).** GNS2DNS
  rejects co-located security records permitted by RFC 9498. The NAMESTORE
  URI importer writes a typed key where the resolver expects the key payload
  alone.
  [GNS provider](adapters/gns-service-std/API.md#ordinary-auxiliary-dependencies) ·
  [RFC 9498](https://www.rfc-editor.org/rfc/rfc9498.html#section-5.2.2) ·
  [Delegation import](apps/gnunet-cli/commands.md#namestore-delegation-import)

### DNS interception

- **DNS interception.** Raw helper/TUN framing carries no IPv6 zone. Linux local
  `OUTPUT` needs original socket and zone ownership, and TPROXY reply
  submission cannot pin the interface across replacement. FreeBSD lacks
  capture and delivery that preserves the original receiving socket and zone.
  Windows receive injection still uses interface indices. WinDivert and the
  WFP receive gate cannot pin the original interface across replacement.
  [Native backends](adapters/dns-service-std/NATIVE_BACKENDS.md) ·
  [WinDivert](adapters/native-std/WINDIVERT.md#packet-metadata-and-injection) ·
  [WFP package](platform/windows/wfp-driver/README.md#package-preparation)
- **Apple DNS Proxy TCP with a missing bound interface (platform).**
  On macOS 15+, iOS and iPadOS 18+, and visionOS 2+, a `fec0::/10` flow
  reported as application-bound can be forwarded once NetworkExtension exposes
  its original interface.
  If `networkInterface` remains unavailable through the TCP opening deadline,
  the provider refuses the flow. The public SDK exposes no alternative source
  for the application binding.
  [TCP routing](adapters/apple-dns-proxy/README.md#flow-availability-and-endpoints)
- **DNS service startup (upstream C).** In C tag `v0.29.1`, the DNS
  daemon clears the validated helper path before passing it to the launcher.
  `SKIP_ROUTING_SETUP=YES` still uses this path. Rust-client to C-service
  qualification requires C to retain the path through helper launch.
  [C startup](https://git.gnunet.org/gnunet/gnunet/file/src/service/dns/gnunet-service-dns.c.html#l1114)
- **DNS monitor and redirector commands (upstream C).** The `0.29.0` and
  `v0.29.1` Meson targets use each other's source and neither is installed.
  The upstream DNS test calls the redirector by name with `-4`, which reaches
  the monitor. CLI comparison requires the correct C target and installation;
  C client IPC can be checked independently with `libgnunetdns`.

### VPN, EXIT and PT

- **VPN/EXIT gateway selection and named-service ICMP (upstream C).** The C VPN
  selects the gateway using the local lease family even when the target has a
  different family. The C EXIT compares a network-order ICMP service AF with
  host-order constants and rejects the request on little-endian systems.
  [VPN gateway selection](https://git.gnunet.org/gnunet/gnunet/file/src/service/vpn/gnunet-service-vpn.c.html#l1418) ·
  [EXIT ICMP handling](https://git.gnunet.org/gnunet/gnunet/file/src/service/exit/gnunet-daemon-exit.c.html#l2308)
- **EXIT UDP forwarding (upstream C).** The C EXIT writes the payload length
  into the UDP length field. Both Internet and named routes index the reply
  tuple before overriding the requested source port, so the emitted tuple can
  differ from the lookup key.
  [UDP header](https://git.gnunet.org/gnunet/gnunet/file/src/service/exit/gnunet-daemon-exit.c.html#l814) ·
  [Internet handler](https://git.gnunet.org/gnunet/gnunet/file/src/service/exit/gnunet-daemon-exit.c.html#l1565) ·
  [Named service handler](https://git.gnunet.org/gnunet/gnunet/file/src/service/exit/gnunet-daemon-exit.c.html#l1627)
- **PT DNS forwarding (upstream C).** The C daemon removes each new DNS
  request from its reply queue before insertion. Its response handler also
  fails to return CADET receive credit, blocking later replies on that channel.
  [Request handler](https://git.gnunet.org/gnunet/gnunet/file/src/service/pt/gnunet-daemon-pt.c.html#l794) ·
  [Response handler](https://git.gnunet.org/gnunet/gnunet/file/src/service/pt/gnunet-daemon-pt.c.html#l866)

### SET, CONSENSUS and REVOCATION

- **Generic SET (upstream C).** UNION can expose later insertions through a
  lazy copy and ignores `FORCE_DELTA`. INTERSECTION emits zero result sizes
  and writes element types in host byte order. [SET contract](crates/gnunet-set/README.md)
- **SETU large differential exchanges (upstream C).** In `0.29.0` and `v0.29.1`,
  the C sender caps IBF bucket bytes without accounting for the frame header
  and CADET limit. The C receiver also counts each slice as a separate round.
  Large C-to-Rust exchanges need CADET-sized fragments. Rust-to-C exchanges
  that exhaust the round limit on fragments need C to count each filter once.
  [SETU framing](crates/gnunet-setu/README.md#fixed-peer-operations)
- **CONSENSUS results (upstream C).** The service grades ECHO votes and selects
  the last ECHO output. It can return locally inserted values or abort on client
  disconnect during final iteration. [Grading contract](crates/gnunet-consensus/README.md#grade-and-result-decisions)
- **REVOCATION recovery and reconciliation (upstream C).** The selected C
  daemon persists only the fixed header of an accepted revocation message.
  Its SETU receiver also rejects elements carrying the full proof.
  [C revocation service](https://git.gnunet.org/gnunet/gnunet/file/src/service/revocation/gnunet-service-revocation.c.html#l373)

### Secret sharing

- **SECRETSHARING generation (upstream C).** General `780→783`
  remains unavailable with GNU 0.29.0 and the `v0.29.1` Git reference. The
  second-round CONSENSUS reveal has a fixed 128-byte FAIR response field that
  cannot carry the full integer response for the specified nonce and challenge
  ranges. The C producer reduces it modulo the ElGamal group order, which does
  not preserve the Paillier equation; its verifier independently rejects the
  correct Paillier equality. C also starts the second CONSENSUS round without
  retaining the request's session ID or start time and serializes a zero
  threshold, including for a singleton. Resume when upstream defines a usable
  reveal proof and fixes verification before aggregation, round handoff and
  share serialization. The client request and share response formats can
  remain unchanged. Then connect the staged two-round driver to the service.
  [FAIR construction](crates/gnunet-secretsharing/README.md#fair-construction)
- **SECRETSHARING cooperative decryption (peer routing and upstream C).** In both reference
  versions, C CONSENSUS forwards the raw configured roster identities through
  SET to CADET, which addresses peers by their derived PILS identities. The
  share and CONSENSUS JOIN carry one identity per participant and provide no
  authenticated binding to a second routing identity. Remote rounds require
  the roster identity to be routable as supplied. The C decryption
  result also uses the original polynomial index to address the compacted
  roster and reports success without checking the threshold. It also relies
  on CONSENSUS returning the local contribution, which the public API excludes.
  Reverse interoperability requires C to retain its own contribution,
  distinguish indices from positions and check quorum.
  [C decryption conclusion](https://git.gnunet.org/gnunet/gnunet/file/src/contrib/service/secretsharing/gnunet-service-secretsharing.c.html#l1807) ·
  [C CONSENSUS API](https://git.gnunet.org/gnunet/gnunet/file/src/include/gnunet_consensus_service.h.html#l62) ·
  [Rust decryption contract](adapters/secretsharing-decrypt-std/README.md#contributions-and-results)

### Base32

- **One-byte decoder input (upstream C).** The `0.29.0` and `v0.29.1`
  `gnunet-base32 -d` commands return success with empty output for any single
  input byte. The C command ignores the failed conversion when its estimated
  output length is zero. Comparing malformed-input exits requires C to reject
  this case. The [Rust command](apps/gnunet-base32/README.md#byte-format)
  returns status 3 without writing a prefix.

### Messenger and OpenID Connect

- **Messenger authorization (upstream C).** The receiver attempts AEAD
  decryption without reconstructing the tag omitted from the 192-byte record.
  [Authorization contract](crates/gnunet-messenger/README.md#authorization-constraint)
- **OpenID Connect key discovery (upstream C).** The optional `/jwks.json`
  endpoint returns one bare JWK. Standard clients expect a JSON Web Key Set
  with a `keys` array. [OpenID Connect contract](adapters/rest-std/API.md#conditional-oidc)

### Statistics and testing

- **STATISTICS WATCH persistence marker (upstream C).** The `v0.29.1` C client
  checks the VALUE UID high bit. C-client parity for the persistence marker
  requires reading the WATCH_VALUE persistence flag. Numeric WATCH cases do
  not cover this marker.
  [WATCH wire behavior](crates/gnunet-statistics/UPSTREAM.md)
- **TESTING netjail configuration (upstream C).** The helper's zero-based
  topology lookups can miss one-based carrier and subnet overrides.
  [TESTING command helpers](adapters/testbed-std/README.md#testing-command-helpers)

### Platform support

- **Windows UNIX communicator.** Windows lacks the AF_UNIX datagrams required
  by this communicator.
  [UNIX communicator](adapters/unix-communicator-std/README.md#wire-format-and-platform-constraints)
- **Windows crash durability.** Anchored directory owners request the native
  barrier on local NTFS. Durable GNS publication and expiry history require
  a directory flush lease under the service identity. The barrier is
  unavailable on remote and other filesystems.
  [Publication contract](adapters/native-std/API.md#anchored-filesystem-operations)
- **watchOS native node (platform).** Physical Apple Watch devices disallow BSD
  socket networking. A native GNUnet peer needs peer TCP and UDP access that
  its ordinary app lifecycle can use. Revisit if Apple exposes that access.
  The [Swift GNS client](platform/apple/README.md#remote-gns) uses the public
  HTTPS path and does not require peer socket access.
  [Apple watchOS networking restrictions](https://developer.apple.com/documentation/technotes/tn3135-low-level-networking-on-watchos)
- **Android 32-bit x86 SDK (deferred).** The [AAR profile](platform/android/sdk-profile.properties)
  excludes `i686-linux-android`. The current ML-DSA backend rejects 32-bit x86
  even in portable mode. Restore the ABI when a maintained backend can recover
  the public key and validate all three RFC 9881 private-key encodings on it.

## Extensions

Full macOS mDNS interception on UDP port 5353 needs its own capture and
original-socket delivery mechanism. The selected upstream DNS service uses
port 53. [Apple DNS backend](adapters/dns-service-std/NATIVE_BACKENDS.md#apple-provider-path)

A native semantic RECLAIM PABC provider remains open. The selected upstream
build installs BASIC attributes and JWT credentials.
[Credential provider](crates/gnunet-reclaim-credentials/README.md)

## Release acceptance

See the [release criteria](spec/gnunet/external/RELEASE.md) for platform runs,
official interoperability evidence and SDK qualification.
