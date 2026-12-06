# Ordinary SECRETSHARING service

`gnunet-service-secretsharing -c service.conf` serves the official threshold
sharing IPC. It loads the Ed25519 key from `[PEER] PRIVATE_KEY` at startup,
creating it if missing. The public key identifies this participant, and the
private key signs its cooperative decryption contributions.

## Startup and configuration

See [SERVICE startup](../../adapters/program-std/README.md#service-startup)
for shared command options and native process setup.

Missing Unix credential settings default to UID=YES/GID=YES on Unix and NO/NO
on Windows. Explicit Unix credential checks remain unsupported on Windows;
endpoint ACLs retain native policy. Immediate shutdown is the default.

## Operations and ownership

`READY` reports bound listeners and active IPC admission. Dependency connections
open as each request needs them.

- `DECRYPT` (781) checks a single-member share against its public key and
  decrypts locally without signing or drawing random bytes. With multiple
  members it checks the local scalar against its commitment and publishes its
  signed partial through CONSENSUS, even if one share is enough. A concluded
  round with too few valid contributions returns `DECRYPT_DONE` with success zero. Set
  `COOPERATIVE_DECRYPTION = NO` in `[secretsharing-service-rust]` to accept
  only singleton decryption, release the signing key after startup, and run
  without a Resolver broker. The default
  is `YES`. Remote rounds also require a working
  [CONSENSUS route](../../adapters/secretsharing-decrypt-std/README.md#request-and-identity).
- `GENERATE` (780) uses a local path for threshold one with an empty roster or
  the configured peer as its only member. On success it returns a
  430-byte `SECRET_READY` (783) frame. Local preparation can begin before the
  requested start time. The service waits until that time before queueing the
  result. Other rosters or thresholds are rejected because of the
  [FAIR construction limits](../../crates/gnunet-secretsharing/README.md#fair-construction).

Each connection admits one request. Client storage leaves room for at least
one operation. The configured quota and the earlier of the service's operation
deadline and the request deadline bound the work. The service records local
completion after writing the full response and retires client and dependency
connections independently during cleanup.

## Resource policy

The `[secretsharing-service-rust]` resource profile has MAX_CLIENTS16,
MAX_OPERATIONS8, OPERATION_BYTES32 MiB, TOTAL_RETAINED_BYTES512 MiB, FRAME_BYTES
65535, IO_SLICE_BYTES65535, FIRST_INPUT30s, PARTIAL_INPUT15s,
OPERATION_TIMEOUT300s, OUTPUT_TIMEOUT15s and SHUTDOWN_GRACE10s defaults. NATIVE_RETAINED_BYTES, MAX_PEERS, MATH_PARTICIPANTS, MATH_RETAINED_BYTES and
WORK_UNITS expose the installed decrypt/math owner's existing finite resources. INDEX_ORDER explicitly selects native/little/big for C's serialized original
indices; native is the default. RESOLVER_FRAME_BYTES/RESOLVER_IO_SLICE_BYTES/
RESOLVER_OUTPUT_FRAMES set the Resolver limits for cooperative decryption. All
impossible/inconsistent profiles are rejected before listeners/business work. Configured maxima are independent; no promise of all maxima at once or RSS is
made.
