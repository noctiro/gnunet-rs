# WinDivert capture and injection

The Windows `windivert` module loads an explicitly trusted official WinDivert
2.2 DLL and opens NETWORK filters against an already installed driver. It does
not download or install a provider. `Driver::load` is unsafe because the caller
certifies native code, dependencies, exact C ABI and thread-safe destruction.
The immutable resolved export table remains owned through native completion.

## Native operations and ownership

`Driver::open` validates queue controls, opens with `WINDIVERT_FLAG_NO_INSTALL`,
checks the driver version and applies the selected limits. Defaults are 128
queued packets, 1 MiB and 1000 ms. The driver's initial default queue limits apply
between native open and parameter configuration. `OpenFailure` retains both
setup failure and an independent failure to close an already opened filter.
Complete bounded interface facts and their native clock sample are prepared
before opening the filter.

A `Session` admits one receive and one injection concurrently. Each `Request`
owns a stable packet allocation, address record, OVERLAPPED, event and original
session reference. A native one-shot threadpool wait holds an independent
reference until the original event establishes I/O completion. No blocking
receive thread, per-packet worker thread or detached Rust reaper queue is used.

Canceling or dropping a request requests cancellation; it does not prove
completion. Original loan storage and the provider remain live until native
completion. Completion releases its directional credit before waking the
caller. A provider that never completes can retain that original loan; callers
must keep teardown deadlines and unconfirmed retirement separate.

## Packet metadata and injection

A receive returns raw IP bytes and opaque original metadata. At receive
completion, the packet's WinDivert timestamp selects an immutable interface view
from at most two complete observations. Both use the native
`QueryPerformanceCounter` clock. A newly observed interface is eligible only for
captures strictly after that view's clock sample; older captures use the previous
view. An unknown index or exact observation boundary refuses that capture.
Unchanged scans preserve the previous interval while advancing the last successful
observation. Capture binding refuses observations five seconds after that sample;
callers must refresh before this finite bound. A regressing clock or failed
refresh cannot renew it. Failed refreshes keep both old views intact, and a
refused capture cannot acquire a later identity.

`CapturedAddress::reply` rechecks the frozen identity before returning a
`ReplyAddress`. It preserves interface/subinterface indices and the original
session identity.
Replies reverse direction except for WinDivert's outbound-only loopback profile.
Inbound routes retain an observed LUID, GUID, interface index and the calling
thread's original compartment. `Session::send` retains the original route through
operation setup and rechecks it under the native handle's admission lock just
before `WinDivertSendEx`.
Outbound routes retain the original compartment, since WinDivert ignores their
interface indices. Wintun shares the same native identity observation primitive,
while retaining its separate adapter ownership and permanent retirement gate.

`Session::refresh_routes` validates a complete snapshot before publishing it.
Refresh leaves the filter and its pending I/O in place. The caller schedules
refreshes and handles any refusal.

Injection through another session is refused even if Windows reused a numeric
handle. The caller supplies a complete packet with valid checksums. A successful
injection receipt requires the complete original byte length. An
`InjectionLengthError` records a violated extent and requires source retirement;
short or failed injections are never continued as a suffix or replayed.

The provider's NETWORK metadata contains indices and a timestamp, without an
interface LUID/GUID or packet compartment ID. Observing identity cannot lock the
interface against replacement between capture, revalidation and injection.

## Shutdown and uncertain exposure

Shutdown, cancellation, filter close and I/O completion are independent
observations. The original handle is removed from admission under a mutex
before its one close attempt; later callbacks cannot operate on a numerically
reused handle. Before that close, the owner makes at most two nonblocking status
queries, one for each still-registered original operation. Terminal results are
saved for the original event callback, preserving a completed operation even if
its callback runs after close. Each callback removes its exact original slot
before publishing completion or releasing directional credit; close cannot query
memory already returned to Rust. No duplicate filter handle or wait for pending
I/O defers the actual close. Repeated close calls return the original native
outcome without repeating these queries; a failed close is never retried.

`ERROR_IO_INCOMPLETE` leaves the operation's status unknown. If its original
handle is closed before a terminal result can be obtained,
`CompletionStatusUnavailable` retains the handle-admission refusal rather than
synthesizing native cancellation. The event alone proves I/O retirement, not the
result or injection exposure. Recovering a still-pending operation's result after
original handle close remains separate work. No API turns that uncertainty into
an unsent-packet claim.

The [DNS host](../dns-service-std/README.md#windows-automatic-capture) owns query
retirement deadlines, native shutdown off the reactor and upstream-port leases.

## Reference interfaces

The boundary follows the official [WinDivert header](https://github.com/basil00/WinDivert/blob/master/include/windivert.h)
and [WinDivert API documentation](https://reqrypt.org/windivert-doc.html).
