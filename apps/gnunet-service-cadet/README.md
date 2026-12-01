# CADET service

```sh
gnunet-service-cadet -c official.conf
```

Application IPC supports ports, local loopback channels, source credit,
receive completion and channel retirement. The default peer backend composes
CORE, DHT and PILS with authenticated KX/ratchet and reliable channels.
`[cadet-rust] PEER_CORE=NO` selects local-only operation and rejects remote opens.
Peer, tunnel and path queries return empty lists in this mode.

## Configuration and startup

The service accepts standard `-c`, `-d`, `-h`, `-L`, `-l` and `-v` options.
Listeners use `[cadet] UNIXPATH/PORT/BINDTO/DISABLEV6`, activation descriptors,
ACL/TOLERANT and `UNIX_MATCH_UID/GID`. UID policy takes precedence over GID.
The shared [native SERVICE driver](../../adapters/program-std/README.md#service-startup)
owns inherited listeners, selected diagnostics, process identity, detachment and
the current-thread runtime. Unix prepares inherited/TCP endpoints before privilege
changes, then completes local endpoints under the configured identity. Windows
verifies the configured process token, imports native activation, and selects
managed console detachment or qualified standalone re-exec. Explicit Unix UID/GID
checks remain unsupported on Windows; endpoint ACLs retain their native policy.

`[PILS] PROFILE` selects `reference029` by default or the official conditional
`deterministic` profile. A local `PILS_PROFILE` assertion must agree. The same
choice reaches observation, DH/signing and HELLO verification. Verification never
falls back to another profile.

Startup waits for verified PILS identity and, in peer mode, matching DH/signing
providers and durable monotime reservation. The separate
[readiness owner](../../adapters/cadet-std/src/startup/readiness.rs) writes stdout READY and consumes the original
parent capability once after local construction. Its finite wait observes logging
and the same sticky stop subscription used by identity and node work. A failed or
canceled submission cannot start another readiness attempt. Readiness does not
promise remote connectivity.
Explicit local-only mode reports its peer backend as unavailable.

## Identity and storage

The application owner retains MQs and logical ports across identity updates and
physical PILS connection loss. Peer recovery stops old CORE, DH/signing, discovery
and TRANSPORT sources, retires affected remote operations and verifies fresh
providers before replacement. Application I/O pauses while the observer has no
current verified identity. A new socket alone grants no identity authority.
Repeated updates and socket retries share the original native recovery deadline
and first physical failure; a late readiness observation cannot clear that bound.
The cap is `PILS_STARTUP_TIMEOUT + PEER_FORCED_DRAIN`, shortened by any inherited
generation bound. Startup verification can impose an earlier bound.
Protocol, resource and clock refusals remain failures. Established local pairs
and frozen output retain their original identity.
Once the peer generation is closing, its local effect drain uses the original
native scheduling epoch independently of the refused logical time source.
Physical source closure still precedes terminal send outcomes and peer release.

`PEER_MONOTIME_FILE` selects the filename stem, defaulting to
`${GNUNET_DATA_HOME}/cadet/rust-monotime`. Each full public identity has its own
`.peer-<hex>` namespace and exclusive writer lease. Returning identities reopen
their durable floor. Reservations precede reset timestamp use; uncertain writes
fence the store. Old unsuffixed internal files are not migrated.

## Resource limits

These `[cadet-rust]` settings are local resource policy:

| Key | Default | Constraint |
| --- | ---: | --- |
| CLIENTS | 16 | positive |
| PORTS | 128 | positive |
| CHANNELS | 128 | at least 2 for a usable own-peer pair |
| SOURCE_BUFFERS | CHANNELS | at least CHANNELS; surplus shares source capacity up to WINDOW |
| WINDOW | 4 | from 1 through 4 |
| IO_SLICE_BYTES | 65535 | positive one-syscall byte quantum |
| LOOP_PAYLOAD_BYTES | 65523 | from 4 through 65523, complete local message string |
| REMOTE_PAYLOAD_BYTES | 64348 | from 4 through 64348, whole remote message bound |
| PILS_STARTUP_TIMEOUT | 10 s | finite and nonzero, on the shared logical clock |

The application service reserves slot counts at startup. It allocates backing
before advertising a source credit or when it retains an incoming payload.
Surplus source slots raise outstanding credit up to `WINDOW`. Native IPC
allocates receive storage after validating each frame header.

| Peer key | Default | Constraint |
| --- | ---: | --- |
| PEER_TUNNELS | 32 | 1 through 64 |
| PEER_CHANNELS | 64 | 1 through 4096 |
| PEER_ROUTES / PEER_ORIGINS | 128 each | 1 through 4096 |
| PEER_FRAMES | 32 | 1 through 4096 |
| PEER_SKIPPED_KEYS | 32 | 1 through 256 per session, for both confirmed and candidate sessions |
| PEER_WINDOW | 1 | 1 through 4 |
| PEER_USED_CHANNELS | 4096 | at least PEER_CHANNELS, at most 1048576 |
| PEER_MONOTIME_RESERVATION | 1024 | 1 through 1048576 timestamps |
| PEER_MONITOR_QUERIES | 4 | 1 through 16 classified management MQs |
| PEER_MONITOR_RECORDS | 4096 | 1 through 16384 rows/responses, including END |
| PEER_MONITOR_PATH_IDENTITIES | 8192 | 1 through 65536 identities per capture |
| PEER_MONITOR_BYTES | 262144 | 256 through 4194304 frozen bytes per snapshot |
| PEER_OPEN_TIMEOUT / PEER_IDLE_TIMEOUT | 120 s each | finite and positive |
| PEER_SEND_TIMEOUT | 10 s | one original admitted CORE send |
| PEER_SEND_RETIRE_GRACE | 5 s | physical MQ retirement after an unsettled send |
| PEER_SHUTDOWN_GRACE / PEER_FORCED_DRAIN | 5 s each | finite and positive |

Peer payload and frame limits are capped at 128 MiB, with a 256 MiB combined
application and peer budget. These are configured capacity bounds. Peer slots
acquire backing on use and release it with the original payload or frame.
Skipped-key buffers grow on receive gaps and are released when their session
retires. Metadata and native framing are additional.

## Discovery and monitoring

Non-neighbor opens and disconnected established tunnels issue DHT_HELLO GETs with RECORD_ROUTE and
DEMULTIPLEX_EVERYWHERE. `[cadet] DHT_REPLICATION_LEVEL` defaults to 3. Each result
must match the original key and type and verify the HELLO and recorded-path
signatures. Each GET retains up to three verified paths with distinct first
hops. Admission requires a current CORE neighbor for the selected first hop.
Native query and open deadlines remain fixed through STOP, cancellation and
source recovery.

Current peer demand also owns bounded TRANSPORT application preferences: one
BEST_EFFORT, bandwidth-zero registration per peer MQ. Retiring a source discards
its registrations; fresh epochs derive requests from current demand.
PEERS/TUNNELS/PATH responses capture bounded Node snapshots.

## Shutdown and statistics

SIGINT, SIGTERM and matching parent-control bytes stop admission. Parent-control
EOF only closes that stream. CHANNEL_DESTROY stops new data/credit/delivery while
accepted outgoing work retains its settlement authority. Remote sends drain on
peer ACK; loopback sends drain after the immutable DATA frame is written.
A fixed 120-second additional channel-drain bound does not extend earlier
operation/process deadlines. Repeated Destroy never renews it.

After the application server stops, peer mode closes the original CORE, DH and
signing sources and drains their effect receipts within the same shutdown grace.
Failure or expiry uses the forced retirement path.

The shared `cadet` STATISTICS publisher samples after application and peer
retirement while inventory still exists. Queue admission is not a transmitted
message; unknown/partial sends are not counted as written. Nonpersistent
publication retains unconfirmed mutations without replay.
`STATISTICS_TIMEOUT` and `STATISTICS_SHUTDOWN_GRACE` default to five seconds.
The final peer summary also reports original CORE send outcomes, including
partial ciphertext retirements. These local observations remain distinct from
peer acknowledgement and application delivery.
