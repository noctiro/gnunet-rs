# gnunet-cli

Commands for GNUnet service IPC and local FS operations.

```sh
cargo build -p gnunet-cli --locked
gnunet-cli --help
```

The [command reference](commands.md) contains examples, configuration selection,
JSON fields and completion/error behavior for STATISTICS, FS, NAMESTORE,
IDENTITY, VPN, REGEX and TRANSPORT.

The `statistics` feature also builds [gnunet-statistics](commands.md#statistics).
The `identity` feature builds [gnunet-identity](commands.md#identity-keys).
The `namestore` feature builds [gnunet-namestore](commands.md#namestore-delegation-import)
for GNS URI import and [gnunet-namestore-zonefile](commands.md#namestore-zone-files)
for zonefile import.
The `fs` feature builds the [installed file-sharing commands](commands.md#installed-file-sharing-commands).
The `regex` and `revocation` features build the installed
[gnunet-regex](commands.md#regex) and [gnunet-revocation](commands.md#revocation) commands.
The `did`, `transport` and `vpn` features build the installed
[gnunet-did](commands.md#did), [gnunet-transport](commands.md#transport-monitoring)
and [gnunet-vpn](commands.md#vpn) commands.
The `reclaim` feature builds [gnunet-reclaim](commands.md#reclaim).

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

NAMESTORE uses the IDENTITY service to look up egos without requiring the
`gnunet-identity` binary.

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
