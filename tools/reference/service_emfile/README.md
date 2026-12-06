# Native service EMFILE suspension observations

The comparison pairs the official STATISTICS daemon with a Rust component
using `serve_statistics_on` and a fixture-only capacity above Darwin's
1024-descriptor boundary.

## Usage

For each process, first fill one listener with clients whose official
GET has returned END. The next accepted socket crosses the native FD_SETSIZE
boundary and is closed before admission. Its peer observes EOF/reset. A
read-only `lsof` snapshot records all 1024 numeric descriptors and maximum1023;
the test parent retains its original high RLIMIT, which is not changed. Then:

1. Queue exactly one GET on the opposite listener. It cannot consume the one
   descriptor that will later be released before the intended observation.
2. Observe no response for350ms, while an original admitted client still GETs.
3. Close the already rejected/unadmitted trigger peer. The queued request still
   has no response for650ms more. No timer-based or unadmitted-close retry is
   treated as success.
4. Physically close exactly one original admitted client. The opposite listener
   must return the official END, and another original client must
   still work.
5. Close every remaining owned peer. Gracefully stop/reap the original process
   and verify all private runtime directories were removed.

Unix-fill/TCP-queue and TCP-fill/Unix-queue run separately. Compare suspension
and resumption, since runtimes can reserve different numbers of descriptors.
Rust must report one rejection and no admitted clients left at shutdown.

In v0.29.1, see `service.c` (`do_suspend`, `accept_client`, `do_resume`,
`finish_client_drop`) and `network.c:initialize_network_handle`. The comparison
covers the ordinary STATISTICS client lifecycle, where `client_persist` is
unused. The observation is bounded by the specified wait windows.

The [Rust fixture](../../../adapters/statistics-std/examples/service_emfile.rs)
uses private state and Unix/loopback sockets. Run the verifier from this
directory on Darwin with `/usr/sbin/lsof` and a parent `RLIMIT_NOFILE` above
8192. Choose an output directory outside every input:

```sh
python3 -B verify.py --repo /absolute/repo \
  --receipt /absolute/normal-statistics/build-result.json \
  --reference-helper /absolute/repo/tools/reference/build_reference.py \
  --output /absolute/new-output
```

The verifier builds the fixture offline with the
[repository toolchain](../../../rust-toolchain.toml) and two jobs.
