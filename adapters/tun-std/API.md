# TUN host API

The host owns qualified native packet sources. Use the [Windows interface](WINDOWS.md)
for Wintun adoption, administration and recovery. Linux can also drive an
[official helper](#linux-vpn-helper) as a separate packet source.

## Device ownership and provisioning

| Constructor | Contract |
| --- | --- |
| `OwnedTun::from_fd` | Consumes and qualifies an existing kernel TUN or utun FD, setting nonblocking and close-on-exec. Rejects arbitrary files and sockets, TAP, VNET_HDR and unsupported headers. Failure closes the consumed FD. |
| `OwnedTun::open_linux` | Opens `/dev/net/tun` and selects raw IP or Linux PI. Omit the name for kernel allocation. |
| `OwnedTun::open_utun` | Connects the macOS utun control socket. Choose the unit or let the kernel allocate one. |
| `OwnedTun::open_freebsd_exclusive` | Creates an unused `tunN`, or clones and renames it to a custom name. An occupied name fails. The interface inherits the process FIB and the FD uses family headers. |
| `OwnedTun::open_freebsd_existing` | Inventories the original devfs node before opening and qualifying it; this avoids cloning a missing name. It enables family headers and owns packet access only. |
| `OwnedTun::open_freebsd_recoverable` | Records creation intent and native identity before publication and retires saved devices on restart. See [checkpoint recovery](RECOVERY.md#checkpoint-recovery). |

Opening allocates or adopts the packet device; apply addresses, link state,
MTU and routes separately. Serialize device administration over its lifetime.
FreeBSD uses verified transient close where supported, otherwise retains a
native cleanup lease for explicit removal. Close duplicated FDs first;
FreeBSD interface destruction can wait for them.

`descriptor()` borrows the FD. `into_handle()` retires the epoch and moves the FD
and cleanup lease; `from_handle` requalifies that owner in a new epoch.
`DeviceHandle::try_into_fd` refuses an attached cleanup lease. Recover the
unchanged owner with `IntoFdError::into_handle`.

Explicit close makes one FD close attempt and then settles any interface lease.
`DeviceCleanupError` preserves both outcomes. An `InterfaceCleanupError` retains the
control socket and permits retry only after checking native identity. Observed
absence settles the lease; replacement does not. `DeviceSetupError` preserves
both a setup failure and a cleanup failure. Drop releases descriptors without
waiting for explicit interface destruction. `AsyncTun::defer_interface_cleanup`
lets close return the pending lease instead of attempting destruction. See the
[FreeBSD recovery contract](RECOVERY.md) for persistent devices and checkpoints.

## Packet I/O

Enter a Tokio runtime with I/O and time enabled, then pass the owner to
`AsyncTun::new`. `try_new` returns it on registration failure. The adapter
keeps one receive slot and one queued output; each poll makes at most one
native I/O attempt.

| Source | Native frame |
| --- | --- |
| Linux raw IP | IP packet without a prefix. |
| Linux PI | Four-byte PI header with zero flags and a network-order ethertype. |
| macOS utun | Four-byte network-order family: IPv4 2, IPv6 30. |
| FreeBSD TUN | Four-byte network-order family: IPv4 2, IPv6 28. Raw IP limit 65,535 bytes. |
| Windows Wintun | Raw IP, up to 65,535 bytes. |

`Received::bytes()` exposes a complete validated IP frame; `native_bytes()`
includes its native prefix. IPv6 jumbograms are unsupported. The VPN engine
owns checksums and peer validation. A `Received` loan pauses reads until drop
but permits writes and close; its bytes remain readable after retirement.
`poll_read_owned` or `try_into_owned` copies the exact native frame when it
must outlive the loan. Allocation failure in `poll_read_owned` retires the source.

`queue` copies into the reusable output buffer. `queue_input` can move storage
with `write_headroom`; refusal preserves input. Both return a `WriteId` scoped
to the current epoch. A complete native write or Wintun submission is
`Written`. WouldBlock and EINTR retain an unwritten packet. A short or zero
write retires the FD and reports the byte counts and unknown outcome; it
cannot be retried as a second packet.

`cancel` and expiry of the original queue deadline settle a retained packet as
`Unsent`. A per-call wait deadline or a dropped future leaves the queue and
original deadline intact. Loss and explicit close report the pending ID.

## Native address and route execution

`plan(Action, original_until)` creates one effect bound to the original device.
`apply` uses the verified native interface for MTU, link state and IPv4/IPv6
address operations. Address and mask updates are separate effects. An accepted
address assignment does not attest to DAD or link readiness.

`OwnedTun::route` and `AsyncTun::route` accept a canonical direct-interface
route with `gateway: None`. The caller drives one request on its own native
control socket. Adds are exclusive. Linux uses NETLINK_ROUTE with the main
table; FreeBSD requires Netlink support and includes the interface's captured
FIB explicitly, including FIB 0. Later `setfib()` calls do not change the control
scope; keep packet routing in the same FIB. macOS uses PF_ROUTE with the original
interface scope and AF_LINK gateway.

`RouteProgress::Submitted` means the complete request was written.
`KernelAck` requires a correlated kernel reply; its error carries the native
errno. Before exposure, cancellation returns `Unsent`. After exposure,
cancellation, timeout, invalid replies or source retirement can leave an
`Uncertain` effect. Partial writes close the socket without replay. The
completion preserves the original action, interface, deadline and independent
write or close errors. Deadlines cannot preempt an in-flight native syscall.
Dropping a wait preserves ownership; dropping the transaction abandons
observation without undoing an installed route.

Gateway-route mutation, policy routing, forwarding/NAT configuration, address
deletion and rollback belong to the caller. An external
`effect.report(actual_result)` yields `Reported`; only the executor can produce
`NativeApplied` or `KernelAck`.

## Read-only IPv6 readiness observation

Call `watch_ipv6(address, prefix, original_until, options)` after assigning an
address. The returned `Ipv6Watch` binds the exact address and prefix and the
original interface epoch, without retaining its FD. Drive it to receive time-local
samples: `Tentative`, `DadFailed`, `Ready`, `Detached` on BSD, `Missing` or
`PrefixMismatch`. Ready means the matching address has usable native DAD flags;
link, routes and remote reachability are separate checks. Sampling continues
until explicit cancellation, the original deadline or source loss.

Linux requires a complete matching RTM_GETADDR dump before reporting presence
or absence. An interrupted, truncated or inconsistent dump is an error. macOS
and FreeBSD read the exact address mask and flags then confirm the mask again;
address-specific EADDRNOTAVAIL means missing. Use the [Windows observations](WINDOWS.md#read-only-observations)
for Wintun's native DAD states.

The sampling interval is configurable from 1 ms to 1 s (default 50 ms). Linux
defaults to 64 datagrams and 262,144 bytes per dump and caps overrides at 256
datagrams and 1 MiB. Cancellation closes only the query socket. The terminal
result preserves the last sample and any close error alongside the cause.
Results after the original deadline cannot satisfy readiness.

## Read-only administration snapshots and route queries

`snapshot(original_until, options)` defaults to link state. Request each IP
family explicitly; unrequested fields differ from native absence or query failure.
`link_mtu()` returns the link MTU, while `ip_mtu(version)` returns the applicable
per-family limit (a separate native row on Windows). The verified getters are a
time-local group; they do not authorize restoration or route removal.

`query_route(destination, prefix, gateway, original_until)` requires a canonical
network and a gateway of the same family, if specified. It returns an owned
query tied to the original interface, table and deadline. It retains no packet
FD. Dropping a wait keeps the query; cancellation closes its control socket.
The receipt separates submission, the native reply and write/close errors:

| Outcome | Meaning |
| --- | --- |
| `Exact` | The native route matches the requested key, interface and gateway semantics. |
| `Absent` | The native query completed and established that the exact key is missing. |
| `Different` | A route was observed but did not match the request. |
| `Unknown` | The query failed, was incomplete or could not establish an unambiguous route. |

Linux and FreeBSD require the original kernel sequence and a complete bounded
dump of the main table or captured FIB. A broader route cannot satisfy the key;
unsupported route styles and duplicate matches cannot produce `Exact`. macOS
requires the correlated scoped PF_ROUTE reply; a matching ESRCH establishes
absence, while a broader-prefix fallback is `Different`. Windows reports the
[native row](WINDOWS.md#read-only-observations).

After Add reports EEXIST, a caller can use `Exact` on the same epoch to verify
an existing route for borrowing. Verification gives no deletion authority and
cannot settle an uncertain mutation on another epoch. The caller remains
responsible for external changes between native reads and any unobserved
interface replacement.

## References

- Pinned GNUnet commit `346358e26d4dcc2dc4f51bef5d52dca29c7d8165`,
  `src/service/vpn/gnunet-helper-vpn.c` and `src/include/gnunet_tun_lib.h`.
- [Linux TUN driver documentation](https://docs.kernel.org/networking/tuntap.html)
  and [Linux UAPI if_tun.h](https://github.com/torvalds/linux/blob/master/include/uapi/linux/if_tun.h).
- Local Apple SDK `net/if_utun.h`, `sys/kern_control.h`, `sys/sys_domain.h`,
  `net/if.h`, `sys/socket.h` and `sys/sockio.h`; exact C struct layout and ioctl
  constants are supplied by the pinned libc bindings rather than surrogate ABI.
- [Apple XNU utun implementation](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/net/if_utun.c)
  for network-order AF framing, and
  [kernel-control implementation](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/kern/kern_control.c)
  for the original connected controller address.

Additional configuration primaries: local SDK `netinet6/in6_var.h`, `net/route.h`,
`net/if_dl.h` and the route(4) manual; Linux UAPI in6_ifreq/rtnetlink/netlink
headers, [rtnetlink(7)](https://man7.org/linux/man-pages/man7/rtnetlink.7.html),
[Netlink ACK documentation](https://docs.kernel.org/userspace-api/netlink/intro.html)
and [Apple route reply handling](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/net/rtsock.c).
FreeBSD uses installed `netlink/netlink.h` and `netlink/route/route.h`, the
[route encoder and handlers](https://github.com/freebsd/freebsd-src/blob/releng/14.5/sys/netlink/route/rt.c)
and [ACK/DONE writer](https://github.com/freebsd/freebsd-src/blob/releng/14.5/sys/netlink/netlink_message_writer.c).
The native error and route-field conventions are also checked against releng/15.1.
Device lifetime uses installed `sys/sockio.h` and `net/if_tun.h`, the
[FreeBSD clone owner](https://github.com/freebsd/freebsd-src/blob/releng/14.5/sys/net/if_clone.c),
[interface rename](https://github.com/freebsd/freebsd-src/blob/releng/14.5/sys/net/if.c)
and [transient TUN lifecycle](https://github.com/freebsd/freebsd-src/blob/releng/15.1/sys/net/if_tuntap.c).

## Linux VPN helper

Enable `helper-process` for `helper::Link`. The owner launches the original
child with the official five VPN arguments and exchanges type 185 frames
carrying Linux PI packets. Its pipe epoch is independent of TUN ownership.
Use read-only interface, route and address observations for native readiness.
Either helper can use the kernel MTU; `GNUNET_VPN_HELPER_MTU` requires the Rust
helper.

The link lends one receive slot and queues one output frame. `queue_input`
can move storage with room for both headers. A partial stdout frame has a
deadline from its first byte. A partial stdin write retains its original
frame, written prefix and deadline. Expiry before exposure is `Unsent`; loss
after exposure reports the original write ID and prefix. A complete pipe
write does not confirm a native TUN write.

Stop closes the pipes and requests child termination. Retain and await
`reap` for the wait result. Stop, wait and stderr errors are independent.
Diagnostics retain up to 4,096 bytes of stderr plus a discard count; stderr
is not a control acknowledgement.
