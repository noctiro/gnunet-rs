# Ordinary CONSENSUS SERVICE

The ordinary installed name and endpoint are gnunet-service-consensus/[consensus].

## Startup and configuration

Configured SERVICE startup, inherited listeners, explicit username before Unix
listener completion, shared selected Logger/Clock/Resolver,
parent control, signals and independent shutdown follow the normal facilities. READY means IPC admission/listeners; it does not require a remote peer.

The shared [Unix entry](../../adapters/program-std/src/service/native/unix.rs)
owns privilege changes and fork detachment. The shared
[Windows entry](../../adapters/program-std/src/service/native/windows.rs)
owns process-token identity verification, native
listener activation, managed console detachment or standalone re-exec, and
original-parent readiness/control. Both use the same foreground and cleanup
owners. Readiness submission is bounded and retains its first admitted status;
initialization and notification failures remain independent.

Missing `UNIX_MATCH_UID` and `UNIX_MATCH_GID` default to YES on Unix and NO on
Windows. Explicit Unix credential checks remain unsupported on Windows; native
endpoint ACLs and configured process identity use their own platform mechanisms.
Run `gnunet-service-consensus -c service.conf`; `-d` selects native detachment.

## Session ownership

The service loads the public identity of `[PEER] PRIVATE_KEY` at startup,
creating the key if absent. Only the public key remains in the running service.
JOIN normalizes its participant list with that same identity, including when
the caller omits the local peer. Each client owns its core session and generic
SET operations. Client disconnect cancels that session and closes its SET
connections. A result counts as delivered only after the full IPC write.

## Resource policy

`[consensus-service-rust]` bounds clients, sessions, task and set counts, frame
sizes, retained bytes and admission and retirement times. `SET_BYTE_ORDER` and
`SET_ALIGN64` select the source ABI for generic SET. Application labels stay
opaque unless the caller supplies a validator.
