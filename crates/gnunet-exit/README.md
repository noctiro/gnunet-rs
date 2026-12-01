# Official EXIT forwarding core

This independently callable Rust core implements the pinned v0.29.1 EXIT raw-IP
forwarding boundary. Actual native TUN/CADET/DNS IO remains an explicit result
port. No FFI, C process wrapper, private wire field, private key, implicit runtime,
thread, clock, random generator or network activity exists in this crate.

The active reference is `src/service/exit/gnunet-daemon-exit.c` and `exit.h` at
commit `346358e26d4dcc2dc4f51bef5d52dca29c7d8165`. EXIT forwards TCP, UDP and
ICMP by building raw IP packets through a TUN helper. The endpoint TCP stack
owns sequence processing, retransmission, congestion control and connection
acceptance. Rust follows that boundary.

## Layer and source dependencies

Default=[] provides noalloc policy and caller-entropy NAT routines. Explicit
alloc enables the bounded Engine and immutable whole-packet/message ownership. All IP parsing, header building, checksums, same-family rewriting, supported
ICMP type translation and truncated ICMP quote parsing are consumed from the
shared gnunet-vpn::packet module. The VPN/EXIT peer codec is the shared
gnunet-wire::official::vpn::PeerMessage. No EXIT-private replacement is invented.

## forwarding behavior

Engine::attached/tun_attached register the native adapter's successful
source/device attachment; no socket or device is inferred from the registration. An accepted channel is bound by accept to that Source, native peer
metadata and the Internet-family/service/DNS CADET port. Handles contain
private Rc identity and checked generations; numeric values are diagnostic only. A new attachment cannot replay an old source's payload or adopt its stale token.

Internet TCP-start/UDP/ICMP requests select an allowed target and allocate a
collision-checked six-tuple using explicit caller entropy inside the configured
TUN subnet. Source ports use the reference32768..61000 exclusive range,
or the original explicit UDP source port. ICMP ignores ports as in C.
Channel admission resolves the configured service port once. Forwarding selects
the transport endpoint directly from that binding and preserves the original NAT
tuple. A peer-supplied destination field cannot retarget the service.

A configured service hash may contain one TCP_REDIRECTS target and one
UDP_REDIRECTS target with different endpoints. Engine construction rejects
same-hash+same-protocol duplicates, including entries with conflicting targets. The first official TcpService/UdpService message selects the matching
transport entry; it never takes whichever same-hash configuration row came first. The native provider binds the common official CADET hash only once; no extra port
or protocol tag is invented. Once a flow has a tuple, its target/protocol/endpoint
remain pinned, and a conflicting transport message requests original channel
closure instead of rebinding it. Existing TCP/UDP service ICMP uses the tuple's
original transport to select its endpoint. An initial ICMP service request has no
TCP/UDP discriminator, so a shared two-target hash is rejected as ambiguous;
single-target service ICMP behavior is preserved.

The core creates IPv4/IPv6 packets and transport checksums. TCP raw header,
sequence/acknowledgment, flags, options and payload are preserved while NAT ports
and checksums are rewritten. UDP length includes its8-byte header. ICMP echo
payload is retained; supported error messages omit the unusable quoted packet
on GNUnet wire and reconstruct IP+8 according to the official EXIT contract. This quote synthesis is an explicit reference requirement, not a fabricated
peer response or network acceptance. Cross-family local-service ICMP uses only
the reference's supported type mappings, including explicit refusal for mappings
C declares impossible.

from_tun accepts only complete raw packets from the exact original TUN,
validates checksums, and matches full tuples. TCP return messages mask source/
destination ports and checksum to zero; UDP_REPLY ports0 preserve the VPN's
original tuple. ICMP echo returns its payload. ICMP errors use their truncated
inner IP+8 tuple to find the original flow, including router errors whose
outer source differs from the remote endpoint, then strip the quote as required
by the wire contract. Addresses/families/protocols cannot silently cross a flow.

TCP lifecycle metadata is observational: local packet construction/writing never
sets established. Only a matching TUN SYN+ACK with the original SYN's
expected acknowledgment records that observed handshake. FIN/RST are observed
without substituting a private TCP implementation or prematurely declaring all
original IO closed.

Optional DNS forwarding (messages 193 and 194) uses an external socket port.
The engine assigns each active job a unique transaction ID and retains its
immutable wire query and original deadline. The port can borrow the query by
calling `dns_query` with the issued job token. Only `dns_written` makes the
original processing receipt ready.

The port validates the response against the original socket and resolver before
calling `dns_reply`, which restores the client's transaction ID. An issued job
stays live during cancellation until the port closes it and calls `dns_retired`.
Timeouts do not create DNS responses.

## Original output and lifecycle ports

`tun_output` and `peer_output` lend one original immutable whole packet/message
with Write, Flow and its original expiry. Reborrowing preserves the same token
and bytes. The native host must retain that scope across pending/cancelled
futures, and use its original deadline instead of restarting a relative timeout.
`submit_peer` moves a leased frame with CADET envelope headroom to the original
port. `tun_attached` records the packet writer's required headroom, and
`submit_tun` offers the original IP allocation to that writer. Refusal keeps the
frame at the queue head. After admission the write token, frame count and full
allocation charge stay in EXIT until the port reports a terminal outcome.

- tun_written means a whole packet write completed on that original
  device. peer_written means the original native MQ frame completed.
  Neither proves remote delivery or processing.
- tun_unsent/peer_unsent require the native port's proof of zero exposure.
  A Book timeout alone is insufficient. A positive short TUN write must really
  close the old device and call tun_lost with the uncertain original Write.
  An admitted MQ suffix must drain on its old socket or that socket must close.
- `begin_batch` reserves the declared inner frame count for one outer CADET
  delivery and sets one deadline for the batch. The engine keeps one batch
  record per flow and one current inner receipt. It emits `Processed` after
  each forwarding write completes; `processing_batched` consumes that receipt
  before the next inner frame can enter.
- The host calls `batch_acknowledged` after writing the complete original ACK.
  This settles every frame in the batch at once, including if the flow has
  begun closing. Without an ACK, `batch_retired` requires actual channel
  retirement and settlement of any native ACK write; `source_lost` retires all
  batches on the physically detached source. The direct `receive` API uses
  `acknowledged` or `processing_retired` for its single receipt.
- Close requests original channel closure. closed records native
  channel retirement, while original leased packet/ACK/DNS debts remain until
  their own callbacks. source_lost requires physical MQ detachment first
  and retires old peer outputs without replay. tun_lost does the equivalent for
  the device, preserving OutcomeUnknown for a positive short write.
- shutdown issues original per-flow/DNS closes plus CloseSource/CloseTun. Native
  cleanup callbacks work without a healthy clock. is_quiescent requires actual
  source/device loss and all original IO/request debts settled, not a logical
  close flag or elapsed TTL.

Fresh address choice checks live and quarantined tuples. Table pressure requests
the oldest live flow close and returns WouldBlock; it does not free/rebind that
slot before retirement. After all debts settle, next_closed reports
the original result once. A bounded memory-only tuple tombstone remains until
an explicit valid clock sample starts/completes configured reuse quarantine. No stale callback can select a subsequently allocated flow generation.

Flow storage grows with admission. Handles check the engine and original
generation at their slot. The exact tuple index includes quarantined mappings
for collision checks but routes replies only to live peers. Receive credit
remains with its original flow. The flow table updates its deadline index
when a flow changes state. Clock advancement selects due flows from that index.
Polling effects and settled closes visits only ready slots, in slot order.
A queued TUN packet shares its input's deadline even when interleaved batches
put an earlier deadline behind a later packet. Once physical debts settle,
the engine requests a fresh clock sample to start quarantine.

`peer_ended` records an original channel destruction while its native
owner still holds earlier DATA. It uses the existing peer_closed fact without
cancelling that original forwarding work. TUN returns no longer match that
peer; a valid late DNS response is discarded without creating peer output. Only a caller-proven never-admitted borrowed peer Write can be explicitly
released; a leased native suffix keeps its exact write/loss debt. The native
adapter admits no new input on that channel, drains only its already held
packet through `Processed` receipts, then calls `closed` and retires the
batch without sending an ACK. Local close and the original deadline can cancel
the remaining work.

All time is supplied through explicit MonoInstant. Backward samples return
TimeUncertain and do not create fake now; physical cleanup still works. Original
input/output deadlines do not reset on retries. Actual traffic can refresh idle
expiry, as genuine activity. Native adapters must additionally enforce their
own finite original physical drain/retirement budgets rather than reporting a
logical deadline as IO quiescence.

Default bounds are 256 flow or tombstone records, 16,384 inner frames reserved
across unsettled deliveries, 512 outputs totaling up to 8 MiB, 65,535 raw IP
bytes, 64,348 bytes per CADET application frame, and 4,096 DNS bytes per flow.
The default idle timeout is 300 s, the input and output lifetime is 30 s, and
the NAT reuse quarantine is 120 s. NAT allocation allows 64 entropy draws by
default. Service and policy rule slices are supplied by the caller.

## Deliberate internal corrections and limits

Active C has internal UDP host/network port/length inconsistencies, mutable
remote tuple/hash mismatches, and ICMP AF switch/lookup defects. Rust preserves
the official wire fields and builds checked IP/transport packets with coherent
tuples. Each CADET channel binds the configured reply profile for its original
peer identity. For an unassigned peer, the first admitted request with a
supported IPv6 AF selects the reply representation. A channel uses the
configured fallback until it can make that selection.

Fragments, unsupported IP headers/types and oversized output receive actual
shared packet/resource refusals. There is no private fragmentation protocol,
synthetic success, invented random nonce or guessed endpoint acceptance. Native
provisioning/routes/TUN ownership, CADET application registration, DNS resolver
IO and regex/DHT/PILS advertisement integration remain independent platform
capabilities. This package does not reopen the stopped original DHT network,
UDP communicator crypto/collision or GNS recovery branches through another name.

## Evidence

The additive `tests/service_protocol.rs` is one pure model for same-hash TCP/UDP
endpoints, duplicate/ambiguous tuple rejection, original tuple stability, ICMP
selection and processing/write-boundary premises.
