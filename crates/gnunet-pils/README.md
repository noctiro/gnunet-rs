# Peer identity lifecycle

The default client encodes PILS requests and verifies signed HELLO announcements
and replies using caller-provided storage. Signing and key exchange run at the
service. The [native host](../../adapters/pils-std/) owns files and connections.

| Feature | Adds |
| --- | --- |
| `derivation` | Derive a contextual seed from a `MasterKey`. |
| `active-identity` | Hold a signing and exchange key for the derived identity. |
| `local-key` | Match a local master key to a client's verified announcement. |
| `service` | Run the identity service, including signing, DHKEM and legacy DH. |
| `alloc` / `shared-frame` | Use heap or shared frame storage with the selected role. |

## Public interface

`MasterKey` owns the initial 32-byte seed. `ActiveIdentity` owns the derived
signing and exchange keys. Neither type implements `Clone` or `Debug`.
`with_active_seed` lets CORE and the communicators construct their own key
owners. A client using `local-key` lends the derived key only while it matches
the current verified announcement. A mismatch leaves remote requests available.

`Service` stores its signed announcement inline; `HeapService` uses exact-length
heap storage and `SharedService` shares one immutable frame among subscribers.
Startup and FEED produce announcements. A host can renew the retained
announcement at `renewal_at()` without changing the key or address set.
Already queued frames retain their original bytes and ordering.

## Signature profiles

The normal v0.29.1 build uses an empty address hash and the label
`gnunet-pils-ephemeral-peer-key`. Its HELLO signatures cover metadata. The
conditional deterministic build hashes canonical addresses and signs them too.
The [LSD0014 text](https://lsd.gnunet.org/lsd0014/) specifies
`gnunet-pils-contextual-peer-key`, but its published vector matches the source's
ephemeral label. Select `Lsd0014Text` to use the textual algorithm. Verification
uses only the selected profile.

## Requests and connection loss

`client::Client` borrows an exclusive `Instance` and bounds pending requests.
Operation IDs, transmit leases and connection epochs belong to that instance.
After all 2^32 wire request IDs have been used, new requests return `Overflow`.
Pending work can still finish; close the connection and collect outstanding
requests before starting a new instance.

- **SIGN, DH and KEM:** Requests may queue while offline. Reconnect replays
  their original bytes and IDs. Cancellation suppresses replay and completion.
  For output already in flight, finish the transmit lease or close the stream.
- **FEED:** Requires a live connection and has no acknowledgement. A full local
  write retires it. On disconnect, a FEED for which no output lease was issued
  is unsubmitted; an outstanding lease makes submission unknown. It is never replayed.
- **Reception:** Unknown or canceled request IDs, duplicate replies and unknown
  well-framed message types are ignored. Invalid known frames or response types fail.
  Pass exactly one complete frame to `receive`: it erases the input on every
  return path. A successful secret moves to a `Secret<N>` owner that erases it on drop.

`prepare_connection_lost` invalidates the old epoch and reports FEED outcomes
before consulting a clock. A new connection cannot begin until `register_retry`
succeeds.

## Identity and result verification

The client checks the announcement's frame, HELLO signature, address hash and
expiration at the supplied UTC time. `announcement()` borrows the verified
frame on the live connection; `last_announcement()` retains public bytes after
loss. Consumers recheck expiration when using cached information.

`KeyTarget::Exact` binds an operation to a public key. A changed key fails the
operation and erases its result. `ServiceCurrent` accepts the key used at
processing. A signature verifies independently against its returned signer and
the retained purpose region. DH and KEM replies carry no peer identity: their
attribution relies on the last verified announcement on the same ordered,
trusted connection. Retire that connection on a protocol error.

## Frame storage

The fixed-capacity client needs no allocator. `HeapClient` retains exact-length
buffers. Both expose `next_request_len` and `next_request` for caller-owned
output. `SharedClient::admit_next_shared` offers the original immutable buffer
to the host queue and issues a lease only on admission. Replay reuses that
allocation; its final owner erases it.
