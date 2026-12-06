# Normal private DV interoperability

`dv_private.py` runs three nodes A–B–C over private Unix communicators.
It imports only the A↔B and B↔C HELLOs and disables discovery of a direct A–C path.

Select B's TRANSPORT with `--middle c`, `--middle rust` or `--middle colocated`.
The colocated profile adds `gnunet-transport-node` to the Rust artifact manifest
and uses that one process for B's TRANSPORT and PEERSTORE. A and C retain
separate services. Use the [multi-node process budget](README.md#multi-node-process-budgets).

## Observations

`dv_core_client.c` uses the official CORE and application APIs. Each caller
suggests B and sends a fixed 16-byte TEST payload. Both ends must receive the
exact payload from the opposite peer and record `PEER_MQ_HANDOFF` after that
peer connects, in either order. The handoff records local queue admission;
delivery is verified by the receive. The run also requires the official CLI's
two-hop Unix route lists and successful caller and service shutdowns.

The manifest binds the C and Rust build inputs and the expanded C defaults.
Use the [pinned C revision](../../spec/gnunet/compatibility-policy.json) for the
C build, CORE caller and `config_dump.c` exporter. Expand every variable before
launch; keep `YES` and `NO` as strings. Reuse unchanged exporter artifacts when
rebuilding the caller, and give each node private endpoints, stores and keys.
