# Configured UDP communicator runtime

This adapter composes the native UDP communicator, PILS identity, NAT
registration, TRANSPORT APPLICATION and the shared Resolver broker. It owns
the sockets, original connections and replay state through bounded retirement.

## Application entry

Call `serve_embedded` on the application's Tokio I/O and time driver. Pass
`EmbeddedSettings` with the existing absolute peer key path, a separate
private replay directory and the shared `RuntimeClock`. Use
`LocalIngress::Explicit` for one or both native IP families; every supplied
listener must bind, and IPv6 must agree with `DISABLE_V6`. Use
`LocalIngress::Configured` to require every enabled listener in the configuration.
The configuration also selects local PILS, NAT, TRANSPORT and RESOLVER endpoints.
UDP reports its addresses to TRANSPORT, which publishes the aggregate HELLO.

The readiness callback receives the verified peer and original UDP socket
addresses after the initial registration write on the local TRANSPORT stream.
An already requested stop skips binding. A later stop drives the same bounded
retirement as the [standalone program](../../apps/gnunet-communicator-udp/README.md).
The application supplies its own process identity and UDP socket permissions.
`EmbeddedSettings.socket_policy` prepares each original socket before bind.
The same policy covers discovery sends, replacement burst scan sockets and
healthy identity replacement; ordinary standalone startup uses the default policy.

## Configuration

Use `[communicator-udp] BINDTO` for IPv4 and `BINDTO6` for IPv6. Either family
can run alone. Standalone startup can skip an address family the OS cannot
create if another selected listener binds; other bind errors fail startup.
`DISABLE_V6` skips a configured IPv6 listener and rejects an explicit IPv6
bind supplied by an embedding host.
To select a link explicitly, use a numeric interface index in the local bind,
for example `BINDTO6 = [fe80::1%7]:2086`. The index remains local to the
socket, discovery and NAT registration; TRANSPORT queue labels omit it.
Neither TRANSPORT address reports nor HELLO advertise IPv6 link-local endpoints,
since the peer cannot use the sender's interface index. The UDP runtime also
ignores NAT address hints with port zero, which do not identify a UDP receiver.
Failed interface scans or refused updates leave the last complete snapshot in
place until its original expiry, two scan intervals after capture. Expiry
withdraws interface advertisements and discovery targets while preserving NAT
claims and the original sockets. A native change hint revokes discovery
routes immediately; discovery resumes after a complete scan.
`DISABLE_BROADCAST`, `REKEY_INTERVAL` and
`REKEY_MAX_BYTES` apply in both modes. `[communicator-udp-rust] ACK_TIMEOUT`
controls the sender's acknowledgement window. See the [runtime contract](API.md)
for identity, publication, recovery and shutdown.
