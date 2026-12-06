# PT protocol core

This crate implements GNUnet DNS translation and DNS-over-CADET state machines.
The default packet and CADET frame codecs require neither allocation nor
cryptography. Enable `discovery` for signed DNS exits, or `alloc` for the
bounded service core including discovery. The [native host](../../adapters/pt-std/)
connects the core to DNS, VPN, DHT and CADET clients.

## Public interfaces

- `packet` validates DNS packets and transforms selected A/AAAA records.
- `exit` encodes CADET DNS messages 193/194. Its discovery helpers reuse the
  [BLOCK DNS advertisement](../gnunet-block/README.md#memory-and-dependencies) and hash the CADET port.
- `core::Core` retains original DNS callbacks, allocation jobs, discovery tokens,
  channels, attempts, deadlines and reply-write obligations.

Create one caller-owned identity domain and configure explicit resource limits:

```rust
use gnunet_pt::{Error, core::{Core, Instance, Limits}, packet::Families};

fn main() -> Result<(), Error> {
    let instance = Instance::new();
    let _core = Core::new(&instance, Limits::default(), Families {
        ipv4: true,
        ipv6: true,
    })?;
    Ok(())
}
```

An attachment represents an observed native DNS connection. Callers supply its
packets and original finite deadlines, execute `Work` through the native ports
and correlate completion using the returned opaque tokens. Source replacement
retires old requests even when service IDs repeat.

`Core::next_wakeup(now)` includes future request/discovery/exit deadlines and
fixed channel-retry targets. Already due work remains available through
`next_work`; an old target cannot hide a later wakeup. Prepared DNS decisions
precede new allocation, channel or query work.

## DNS translation

POST scans answer, authority and additional sections. Each selected A/AAAA record
requires an original same-family VPN allocation. A packet with no selected
records keeps only its callback and returns `Forward`. For a rewrite, admission
reserves input, output and replacement slots before exposing allocation work.
Final transformation runs once and validates all compression aliases before
exposing an immutable answer. A failed allocation or invalid transformation
drops the original callback.

Rewritten native replies use zero TTLs, clear AD and preserve unrelated bytes.
The pure `packet::rewrite` API instead clamps TTLs to the remaining VPN lease.
Original input is immutable. Existing RRSIG bytes cannot authenticate changed
RRsets. Parsing borrows unchanged wire fields and uses bounded scratch for name
expansion. After reply queue admission the caller owns the output. The core keeps
the callback and its budget charge until the original write or source loss.

## DNS exit discovery

Signed advertisements use official purpose 11 and bind expiration to the peer.
Discovery uses SHA512("dns"), DHT block type 10, replication 1, options 1 and an
empty extended query. CADET uses SHA512("exit-dns"). Each channel has unique DNS
IDs, bounded attempts, response correlation and explicit send/receive credit.

`Discovery::result` checks the DHT key, block type and signed extent and
binds the candidate to its lookup. `Core::advertisement` verifies the
signature and requires a future expiration before granting exit authority.

PRE admission reserves one buffer large enough for the encoded query and the
attached source's maximum permitted DNS reply and saves the original transaction
ID separately. Channel replacement reuses the query buffer with a fresh wire ID.
A valid reply replaces the query in that buffer and restores the original ID.
Queueing or canceling may release the buffer, but only the original reply write
or DNS-source retirement releases its budget charge.

The host owns actual lookups, connections, native hard deadlines and cleanup.
VPN/EXIT own address leases, forwarding, devices and routes. Protocol compatibility
and release acceptance follow the [central contract](../../spec/gnunet/compatibility.md).
