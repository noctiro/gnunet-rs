# Conversation service

`gnunet-service-conversation -c service.conf` composes official local IPC,
per-Line call state and original CADET/PILS sources. Each Line owns its caller
frames and native source state. Caller ego keys and network peer identities
remain distinct.

## Startup and configuration

See [SERVICE startup](../../adapters/program-std/README.md#service-startup)
for shared command options and native process setup.

`[conversation]` selects the official listener and service options. Missing Unix
credential settings default to UID=NO/GID=YES on Unix and NO/NO on Windows.
Explicit Unix UID/GID checks remain unsupported on Windows; endpoint ACLs retain
their native policy. Node-wide `[PILS] PROFILE` selects the identity-verification
profile; an explicit local `PILS_PROFILE` assertion must agree.

`[conversation-service-rust]` selects Lines/calls, per-Line core and
CADET/PILS/HELLO resources, UTC uncertainty and finite startup, input, peer,
ringing, write, close and shutdown bounds. The shared clock has 4096 waiter slots.

## Readiness and ownership

READY denotes listener and IPC admission. It does not promise verified remote
ringing, pickup, publication or sound-device readiness. The original parent
notification has a bounded wait that observes logging and native/parent stop.
Partial/whole writes and source identities reach their original owners; local
completion never manufactures a remote acknowledgement. Physical retirement
and independent cleanup precede STOPPED. Undrained original debts prevent a
successful stop claim.

Sound devices, phone-record publication and GNS calling belong to the
[client/media workflow](../gnunet-conversation/README.md). Calls with C peers
depend on [encrypted CADET channels](../../IMPLEMENTATION_STATUS.md#cadet).

## Call and source recovery

Remote channel loss retires its original live call and queues the local733
HangUp notification under the original close bound. It preserves the registered
phone and healthy local CADET/PILS sources. A channel-loss notification records
failure; it does not imply a received peer hangup or successful pickup.

After a Conversation service replacement, an existing registered-phone SDK
owner may explicitly reregister following its actual source loss. This creates
a fresh attachment for731 while retaining its original whole lifetime. Old
calls, controls and media are retired. A fresh outgoing call uses a new Line;
an old call token cannot authorize it even if the new service reuses a numeric
CID. See the [client ownership contract](../../adapters/conversation-client-std/README.md).
