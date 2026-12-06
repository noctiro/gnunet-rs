# STATISTICS inherited listeners

On Unix, the launcher passes `LISTEN_FDS` and colon-separated numeric
`LISTEN_FDNAMES`. These are the actual descriptor numbers and need not start
at 3. `LISTEN_PID` is ignored. The launcher retains ownership of inherited
Unix socket paths. See the shared [Unix activation contract](../../adapters/service-runtime/README.md#unix-activation-and-path-ownership)
for descriptor checks and configured private listeners.

Start the official C daemon with inherited sockets already nonblocking. It
drains accepts on those sockets and can block on a blocking listener. Rust
normalizes inherited sockets during capture.

## Reference probes

The probe exercises nonconsecutive Unix, IPv4 and IPv6 listeners, including
prequeued connections and listeners inherited in stdio slots. It checks
official GETs and graceful shutdown of the supplied normal daemons, preserving
parent-owned socket paths. The Rust case also checks NoDB and help with an
inherited stdio listener.

```sh
cargo build -p gnunet-service-statistics --example statistics_activation_probe --locked --offline
python3 apps/gnunet-service-statistics/tests/activation_process.py \
  --probe target/debug/examples/statistics_activation_probe \
  --reference /path/to/normal-C-build-result.json \
  --rust-service target/debug/gnunet-service-statistics \
  --output /path/to/new/proof-directory
```
