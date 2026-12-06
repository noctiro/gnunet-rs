# NAT protocols and registration state

`gnunet-nat` implements NAT address policy, STUN and GNUnet ICMP traversal
without `std` or allocation. The `alloc` feature adds registration and provider
state. [gnunet-wire](../gnunet-wire/) owns the NAT, NAT-AUTO and test IPC
formats; the [native host](../../adapters/nat-std/) owns interface scans and
network I/O.

## Wire profiles

The listener selects the client’s native sockaddr layout (Linux, Darwin,
FreeBSD or Windows) and byte order. `RawAddress` retains original padding;
canonical address writers clear it. Frame headers and ports use network order.
`ADD_GLOBAL_ADDRESS` stores a network-order 16-bit length in a native 32-bit
field. The codec preserves the candidate bytes; a NAT provider decides which
addresses it can use. `REGISTER` accepts the bounded section bytes permitted by
C `strndup`; producers should append a NUL. There is no request ID, ACK,
UNREGISTER or CANCEL. A complete write reports local submission only.

## Registration ownership

`address::Advertised::interface` classifies a native unicast observation and
preserves its IPv6 scope. `address::AddressPolicy` projects it onto one original
registration binding without allocation. Each binding adopts its own port from
the registration when the observation has no port. An explicitly zoned IPv6
link-local binding matches observations only on its own zone. Service owners
deduplicate projected addresses and publish their effective add/remove changes.

The external IPv4 monitor advertises a port-zero address to registrations
with a private or wildcard IPv4 binding. Its scope is `EXTERN | LAN` for
a private result and `EXTERN | GLOBAL` otherwise. A configured
`HOLE_EXTERNAL=AUTO` also supplies a separate `GLOBAL | MANUAL` endpoint
for each matching binding. Passive STUN reports always use `EXTERN | GLOBAL`;
identical hints remain advertised until their last provider withdraws them.

`state::Core` commits a provider snapshot, its expiry and the affected
registrations together. Each registration queues at most two deltas per
effective-address slot: a withdrawal of a previously delivered address and an
addition for its current snapshot. A withdrawal cancels an undelivered addition.
Global hints and reversals share a separate recipient budget; repeated
observations remain distinct. The host can drain one source at a time or take
the oldest event across sources. Disconnecting drops that source's queued
output and retires its scoped providers.

The native host expires providers before draining notifications and stops
resources on clock failure. STUN and raw ICMP observations are unauthenticated;
a provider intent or a sent packet never installs an address.

The supported API provides register/snapshot/expire/provider retirement/source retirement, effective-set add/removes, scoped manual/AUTO/STUN/UPnP observations, and IPv4 reversal plans/notifications. Actual OS enumeration, Resolver DNS, UDP transactions, IGD/UPnP, helper processes, service/client MQ, PROGRAM/foreground, and NAT-auto orchestration live in gnunet-nat-host, gnunet-nat-client-host, gnunet-nat-test-host and gnunet-nat-helper-host, with separate true IO receipts. The pure endpoint plausibility predicate compares full Internet endpoints; a native client must retain raw native bytes to reproduce C GNUNET_NAT_test_address's exact sockaddr memcmp including padding.

## Corrections to internal C defects

* gnunet-service-nat.c:is_nat_v4 uses192.168/12 and172.16/16 despite RFC1918 comments. Rust uses192.168/16 and172.16/12 (plus official CGNAT and link-local ranges).
* gnunet-service-nat_stun.c:stun_get_mapped compares STUN family to AF_INET(2), while standard STUN IPv4 family is1, and its attribute loop does not honor4-byte padding. Rust parses standard family1/IPv6family2, checks padding boundaries, prefers standard XOR over Microsoft XOR/plain, and supports explicit original transaction/source/deadline correlation. Consequently the defective pinned C parser may reject a valid standards-compliant STUN response; no private malformed fallback is emitted.
* gnunet-service-nat.c:handle_stun first inserts a new STUN server then emits GNUNET_NO instead of an add. Rust's first observation adds its effective endpoint and removals happen on change/expiry. Wire notification layout is unchanged.
* nat_auto_api.c connects to nat, but the active service is nat-auto. Native adapters select nat-auto; raw IPC codec preserves all status/type values including raw0 produced by this pin's active daemon. Meson builds only gnunet-service-nat-auto.c; legacy sweeping probes are not represented as active C capabilities.
* Class PRIVATE denotes highly sensitive addresses, not RFC1918. IPv6 MAC-derived IID bytes11/12 carryFF/FE and receive the PRIVATE modifier; LAN scope and global scope are distinct.
* Helpers preserve both reversal packet variants and zero-port ordinary-probe diagnostic observations. Rust builders use a checked ones-complement checksum and native raw-length profile instead of unaligned C struct casts/UB. Helper success must require complete sends, not C's unconditional process0.

Logical clock rollback cannot renew an address expiry or revive an expired
allocation. The allocation-backed owner requires checked AtomicU64 instance
identity; the default no-allocation codecs do not require it.
