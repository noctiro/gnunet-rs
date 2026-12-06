# gnunet-rs

An independent, native Rust implementation of GNUnet, targeting interoperability
with official C peers, clients and services. See the
[compatibility baseline](spec/gnunet/compatibility.md#reference-versions) and
[known gaps](IMPLEMENTATION_STATUS.md).

## Getting started

From the repository root, use the pinned [Rust toolchain](rust-toolchain.toml)
to build the [CLI](apps/gnunet-cli/README.md) and list its commands:

```sh
cargo run -p gnunet-cli --locked -- --help
```

Use [native node staging](tools/xtask/node/README.md) to install the programs
and configuration, or use the [NixOS package and service](platform/linux/nixos/README.md).
The [application index](apps/README.md) lists standalone services and their
configuration; [`gnunet-node`](apps/gnunet-node/README.md) runs the embedded
peer in the foreground.

Linux, macOS, Windows and FreeBSD are native release targets. See the
[Android](platform/android/README.md), [Apple](platform/apple/README.md) and
[OpenHarmony](platform/openharmony/README.md) deployment guides for their SDKs.

## Libraries and SDKs

The [Rust facade](crates/gnunet/README.md) exposes portable engines by default
and native adapters through explicit features. Use the
[embedded node](adapters/node-std/README.md) to run a peer on an application's Rust
runtime, or the [C SDK](platform/sdk/README.md) from a native application.

## Development

- [Architecture](ARCHITECTURE.md): layers, ownership and runtime boundaries.
- [Testing](tests/README.md): local commands and the CI matrix.
- [Tools](tools/README.md): development, C reference and performance workflows.
- [Release criteria](spec/gnunet/external/RELEASE.md): evidence and qualification.
- [Security](SECURITY.md): vulnerability reporting.

## License

[MPL-2.0](LICENSE). Bundled data and dependencies retain their own
[notices and licenses](NOTICE.md).
