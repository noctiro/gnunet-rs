# gnunet-rs

`gnunet-rs` is an independent, native Rust implementation of GNUnet. It targets
interoperability with official C peers, clients and services in both directions.
Check the [reference versions](spec/gnunet/compatibility.md#reference-versions)
and [known limits](IMPLEMENTATION_STATUS.md#known-limits) before mixing implementations.

## Getting started

From the repository root, use the pinned [Rust toolchain](rust-toolchain.toml)
to list the available commands. This builds the CLI without starting a peer.

```sh
cargo run -p gnunet-cli --locked -- --help
```

| Task | Start here |
| --- | --- |
| Run a local peer in one process | [Foreground node](apps/gnunet-node/README.md#run) |
| Run separate services under ARM | [Stage the programs and configuration](tools/xtask/node/README.md), then [start, query and stop the services](tools/xtask/node/README.md#run-the-staged-arm-managed-services) |
| Use a command or configure a service | [CLI features](apps/gnunet-cli/README.md#command-features), [command examples](apps/gnunet-cli/commands.md), [application guides](apps/README.md) |
| Deploy a system service | [Linux, macOS, Windows and FreeBSD](apps/gnunet-node/README.md#system-services) or [NixOS](platform/linux/nixos/README.md) |

## Libraries and SDKs

The [Rust facade](crates/gnunet/README.md) exposes portable engines by default
and native adapters through explicit features. Use the
[embedded node](adapters/node-std/README.md) to run a peer on an application's Rust
runtime, or the [C SDK](platform/sdk/README.md) from a native application.
For platform SDKs, see [Android](platform/android/README.md),
[Apple](platform/apple/README.md) and [OpenHarmony](platform/openharmony/README.md).

## Development

With [just](tools/README.md#task-runner) installed, run `just` to browse tasks
or `just dev` to start a temporary loopback node. Try `just check` for source
policies and `just test gnunet-block` for a single package.

- [Architecture](ARCHITECTURE.md): ownership across [core libraries](crates/README.md) and [native adapters](adapters/README.md).
- [Protocol contracts](spec/gnunet/README.md): compatibility policy and subsystem inventories.
- [Testing](tests/README.md#verification-commands): local checks and [C comparisons](tests/README.md#official-c-comparisons).
- [Tools](tools/README.md): development, C reference and performance workflows.
- [Release criteria](spec/gnunet/external/RELEASE.md): evidence and qualification.
- [Security](SECURITY.md): vulnerability reporting.

## License

[MPL-2.0](LICENSE). Bundled data and dependencies retain their own
[notices and licenses](NOTICE.md).
