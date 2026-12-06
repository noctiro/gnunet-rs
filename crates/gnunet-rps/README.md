# gnunet-rps

The `alloc` feature provides a `no_std` GNUnet RPS protocol owner and independent
client samplers. It implements the active v0.29.1 RPS peer messages through
`gnunet-wire`.

The `alloc` feature enables the sampler and service, which accept injected
entropy and ranking. The independent `crypto` feature provides `HmacRank`,
`main_group_hash` and `subgroup_hash` from [gnunet-hash](../gnunet-hash/README.md).
Both native RPS adapters use these algorithms. For frame codecs alone, use
`gnunet_wire::official::rps`.

## Public interface

Brahms rounds use independently keyed HMAC-SHA512 min-wise history, fresh
unbiased random permutations, 45% push, 45% pull, 10% history, and the actual
push-flooding admission bound. View targets and history sizes are bounded and
can follow NSE estimates through `resize_all`. Round timing has bounded
one-half to three-halves jitter. Public local discovery sends bounded
CHECK_LIVE and PULL_REQUEST frames; local writes do not prove a remote peer is
live. A correctly attributable remote message is needed before sampling/view
qualification. An inbound PUSH does not bypass the view flooding rule.

Each original client sampling request owns independent HMAC elements fed by the
biased stream. Each returned element requires at least two observations
and is used once; a consumed element receives a fresh secret key. Results can
contain repeated peer identities. The currently implemented reference sampler's
probability value is zero, and no statistical or authentication proof is
claimed. Cancellation drops only that original operation. The native SDK must
retain its request identity, deadline, partial results, source loss and
original error; an incomplete sample is not a successful reply.

Group, client and effect handles carry an instance brand and never-reused
serial. Destroying and recreating an identical subgroup hash creates a new
handle. Native channel owners must additionally reject late callbacks for an
old channel before passing group/peer input here. The host must apply
receive credit only after successful core admission, and must return each
admitted original effect's Written, Unsent or Lost disposition. None is
a remote semantic ACK. Lost requests are not silently replayed. Subgroup ports
may be shared by local clients with the same coherent interval and close after
the last selection. One ClosePort action retires the original group port and all
of its channels, without allocating one effect for each known peer. Old admitted actions remain terminally owned after group
or client retirement.

View requests with N > 0 yield N total snapshots including the initial one;
zero means continuous. View/stream cancellation suppresses future and queued
unadmitted replies. There is no wire END/ACK or sampler request ID. Selected
subgroup stream/view context is kept separate. The implementation does not
copy reference bugs where view cancellation becomes infinite, a view update
crosses subgroups, or main-group stream observations enter a restricted
subgroup's sampler. Peer PULL_REPLY lists respect the smaller CADET
application-frame bound, independently of the IPC view limit; an oversized
view supplies a uniformly selected bounded subset. On receive, the frame is
validated against the wire bound and candidates are admitted against the local
peer budget.

## Limits

Limits bound groups, clients, peers, sampler slots, view entries, effects, and
retained allocations. Tables grow fallibly. Peer input, Brahms rounds, and NSE
target changes stage affected records, outputs, and required growth before
publishing them. A resource, rank, or entropy failure leaves that group's state
and original outstanding pulls unchanged. PULL reply hints beyond the available
budget may be skipped while consuming the original correlated reply.

Accounting includes the peer directory, sampler storage, original snapshots,
and heap staging capacity. Probe triplets fit inline. Queued and admitted
effects share reusable slots, and the service releases oversized effect tables
when the backlog drains. Polling reads the earliest probe or PULL deadline in
each group. Due peers retire in admission order. A scheduled round can reuse
the freed slots for history probes, and an NSE target change leaves the peer
table in place.

## Shutdown

See the [core/host contract](API.md#contract) for effect retirement,
`peer_closing` and retrying shutdown after `Capacity`.
