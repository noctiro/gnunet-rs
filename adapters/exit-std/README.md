# Actual native EXIT runtime adapter

This package implements a callable production adapter over the existing
CADET CLIENT, verified TUN/utun/Wintun owner and literal-resolver UDP sockets. It does
not create a detached task/thread, C helper/process wrapper, private protocol,
route, address configuration, advertisement or discovery result.

Driver::new(engine, fresh_cadet, Option<OwnedTun>, bindings, resolver, limits,
entropy) consumes native owners and fixed resources. The foreground owns
the CADET Instance/PortSlot/ChannelSlot vectors outside the borrowed Client,
avoiding self references. The TUN descriptor must already be genuinely verified
by gnunet-tun-host; this adapter registers it on the current shared Tokio reactor.
On Linux, `helper-process` exposes `PacketSource::helper` for adopting an
already spawned official EXIT helper and retaining it through process retirement.
Windows uses the same packet/admin path through the [Wintun reactor](../tun-std/WINDOWS.md). DNS-only EXIT may supply None and requires no TUN. A non-DNS binding without an
device is refused. Fresh/idle CADET ownership is required; no old pending
byte cursor or logical operation is adopted from another driver.

The canonical source clock comes from the CADET endpoint. Caller-provided
Entropy remains explicit; OsEntropy uses getrandom at admission and keeps
its original provider error for take_failure. No fallback timestamp/nonce/random
value is generated. No C private-key file is read or hashed.

## native boundaries

poll/drive fairly run the original CADET MQ, peer frames/processing receipts,
core effects, whole TUN reads/writes, DNS sockets and physically settled flow
observations. Dropping a waiting future leaves the same owners/cursors/packets
inside Driver. Shared PROGRAM/startup/configuration/privilege and Resolver setup
remain the foreground's job; the adapter takes explicit native owners instead
of starting a second runtime, resolver, service IPC or administrative helper.

remote channel destruction retains only the DATA already held on that
original channel/Flow. Its inner cursor waits for the existing forwarding
receipt: a whole original DNS query write or the TUN packet completion. It does not wait for a DNS response. The exact DNS socket is then retired when
its peer is gone; a late response has no consumer and creates no peer reply. Only after those original inner receipts finish, or local cancellation or
expiry revokes them, is the Flow finally closed and processing debt retired. No new receive_done/ACK or peer DATA is admitted on the gone channel. Other MQ
channels and credits remain pollable, and already admitted native suffixes keep
their original Written/loss accounting.

The batch deadline starts when outer DATA arrives. After remote destruction,
the driver also caps the drain by native `io_grace` and any earlier close
deadline. Expiry cancels the remaining held input on that flow. A pending
native read, write or destroy still has its own deadline for the original MQ.

Official bindings use gateway_port(exit-ipv4/exit-ipv6), the configured exact
service hash or SHA512(exit-dns). Arbitrary replacement hashes are rejected. Actual PORT_OPEN writing comes from the CADET client. Incoming channel metadata
uses the channel/port/peer supplied by that exact physical MQ. Each flow is
bound to the Engine Source corresponding to the CADET epoch. Tuple/NAT/
packet/checksum/ICMP/TCP/DNS business behavior remains in the shared pure core.

DATA sends need CADET credit. EXIT reserves envelope space when it builds DNS
replies and TUN returns, then transfers the same allocation to the original
CADET queue. If admission is refused, EXIT keeps the original frame and deadline.
Once admitted, the Engine `Write` stays charged and maps to the native `Transmit`
until matching `Written` or physical MQ loss. An admitted suffix drains on its
original stream or retires with that stream. Reconnect can restore listening
ports, while application frames stay scoped to their original attachment.

CADET outer DATA may contain multiple inner GNUnet frames. The driver reserves
their total count in the [EXIT core](../../crates/gnunet-exit/README.md) when it
admits the delivery. It retains the original packet, cursor, batch token and
only the current inner receipt. Once every inner frame has completed its TUN
or DNS write, the driver queues one `receive_done` and moves the batch token
to the pending write. A complete `Written` callback settles the batch. If the
flow closes while the ACK is pending, the driver keeps it until the write
finishes or the MQ detaches. A delivery without a queued ACK retires when its
channel retires.

EXIT reserves prefix space for the attached TUN or helper and transfers the
original packet allocation to its writer. The write stays charged to EXIT
until the original `WriteId` settles. `Written` means a complete device write,
Wintun ring submission, or helper pipe frame acceptance. A zero-exposure
retirement is `Unsent`; a positive short device write
closes the old descriptor and reports OutcomeUnknown through tun_lost; no suffix
is sent as a new packet. Received normalized raw IP keeps its original verified
epoch through bounded backpressure. Explicit packet drops are observable and
never become successful forwarding/receive_done. After TUN loss, Internet/service
bindings are disabled and actually withdrawn; DNS can continue independently.
`Driver::replace_tun` accepts an explicitly prepared replacement after old source
retirement and any helper reap. Refusal returns the original supplied source.
The caller verifies addresses/routes/DAD before admission. A new core TUN token
reenables non-DNS bindings while preserving CADET owners, DNS work, old-flow
cleanup and original deadlines. Old TUN packets and administrative mutations are
not replayed.

Each DNS job owns a fresh UDP socket and borrows its immutable query from the
core using the original job token. Only a complete datagram write calls
`dns_written`. Retries use the same socket and query until the original deadline.

Replies must match the configured server IP, port and IPv6 scope, the transaction
ID, the response flag, the opcode, and every question in order. Question types and
classes must match exactly; names are compared without ASCII case sensitivity.
Only queries that use compression need stored question expansions. The runtime
discards unrelated datagrams and submits matching replies from receive storage.
It retains a separate reply only while waiting for space in the core output queue.
On cancellation, error or timeout it closes the socket before calling `dns_retired`.

## Clocks, cleanup and caller ports

The driver checks source-clock regression and returns TimeUncertain; it
does not replace now. One reusable native timer wakes the caller for the
earliest core deadline, native I/O bound or caller wait. Original input,
output and DNS deadlines stay fixed on retries. Native grace begins at the
original effect boundary. Per-source I/O errors retain their cause and scope.
A caller must finish errors with shutdown.

request_shutdown requests the original per-flow/DNS/source/device effects. Synchronous shutdown independently closes the CADET MQ, TUN and all DNS
sockets before reporting callbacks, even when the clock/peer/Resolver has failed. It attempts every cleanup and returns the first refusal plus the core's
quiescent state. Drop uses the same cleanup. A close flag or expired TTL
is never accepted as evidence that old native bytes/sources have retired.

binding_status is the explicit readonly port for an independently owned external
advertiser. announced only describes local PORT_OPEN writing on the current
MQ; it says nothing about configured routes, global reachability, remote app
acceptance, regex publication or DNS-exit DHT advertisement. Their work is neither resumed nor renamed as EXIT work.

The [EXIT foreground](../../apps/gnunet-daemon-exit/README.md) supplies process
startup, privilege handling and device/address/route provisioning. The adapter
requires verified native owners and explicit shutdown before exit.

## Bounds

Defaults are 32 ports, 64 channels, 64 inner frames per outer DATA, 32 DNS jobs,
4,096 DNS bytes, 16 questions, 5 s native I/O grace and 30 s for first channel
input. At startup the driver checks that the core budget can reserve a full
delivery for every channel. Reserved frame counts do not allocate per-frame
metadata.
