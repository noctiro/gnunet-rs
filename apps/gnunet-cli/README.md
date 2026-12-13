# gnunet-cli

Use `gnunet-cli` to query services or work with local files and keys. From the
repository root, build the CLI and its companion commands:

```sh
cargo build -p gnunet-cli --locked
./target/debug/gnunet-cli --help
```

The [command examples](commands.md) assume the binaries are on `PATH`.
For a local build, prefix each binary name with `./target/debug/`.

An explicit socket path selects that service endpoint. Commands supporting `-`
resolve the endpoint from normal configuration. Service commands require a
listening service; local FS/crypto operations use their documented local inputs.

## Command features

The default build includes all command groups. Each group also has a Cargo
feature with its command name, such as `statistics`, `fs` or `identity`. Help
lists the selected groups. A focused build admits only its client dependencies:

```sh
cargo build -p gnunet-cli --no-default-features --features statistics --locked
```

| Feature and command group | Additional binaries built by this package |
| --- | --- |
| [cadet](commands.md#cadet-inspection) | None. The [stream and echo command](../gnunet-cadet/README.md) is a separate package. |
| [did](commands.md#did) | `gnunet-did` |
| [fs](commands.md#fs-local-repository) | [File-sharing commands](commands.md#installed-file-sharing-commands) |
| [identity](commands.md#identity-keys) | `gnunet-identity` |
| [namestore](commands.md#namestore-administration) | [gnunet-namestore](commands.md#namestore-delegation-import) for GNS URI import and [gnunet-namestore-zonefile](commands.md#namestore-zone-files) for zone files |
| [peerstore](commands.md#peerstore-input) | None |
| [reclaim](commands.md#reclaim) | `gnunet-reclaim` |
| [regex](commands.md#regex) | `gnunet-regex` |
| [revocation](commands.md#revocation) | `gnunet-revocation` |
| [statistics](commands.md#statistics) | `gnunet-statistics` |
| [transport](commands.md#transport-monitoring) | `gnunet-transport` |
| [vpn](commands.md#vpn) | `gnunet-vpn` |

NAMESTORE uses the IDENTITY service to look up egos without requiring the
`gnunet-identity` binary.

## Output and completion

FS output uses [PROGRAM's bounded writer](../../adapters/program-std/src/output.rs).
Rows count as emitted after write and flush. A pending Windows stdout write
at stop or deadline reports an output error. Terminal FS output has five
seconds for cleanup; `fs cat` writes the original bytes to stdout.

Protocol name arguments retain Unix bytes. On Windows they require Unicode and
enter the wire as UTF-8; isolated native surrogates are rejected. Filesystem paths
keep their separate native representation, including attached `--output=PATH`
options. FS JSON byte fields use the local native codec; they are not GNUnet wire
encodings.

Streaming output may precede a failure. Require exit zero and the command's
terminal completion event. Timeouts, local writes and empty observations are not
remote acknowledgements or not-found results. Mutations with unknown outcomes
are not automatically replayed.
