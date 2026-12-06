# gnunet-qr

Decode a QR/barcode from a PNG or selected camera and dispatch its original URI
through the shared configured GNUnet handler on Linux, macOS, FreeBSD and Windows.

## Usage

```sh
gnunet-qr [-c CONFIG] [-V] -f FILE
gnunet-qr [-c CONFIG] [-V] --device DEVICE [--silent]
```

`-f` or `--file` selects a native PNG path and takes precedence over camera
settings. `-V` or `--verbose` logs scan progress; repeating it also writes
progress to standard output. The [URI selector](../../adapters/uri-std/README.md)
validates the decoded symbol before launching a handler with inherited stdio.

## Configuration

`[qr-rust] LIBZBAR` selects ZBar; `LIBPNG` selects libpng 1.6 for PNG input.
Windows requires absolute DLL paths for the relevant providers:

```ini
[qr-rust]
LIBPNG = C:\GNUnet\providers\libpng16.dll
LIBZBAR = C:\GNUnet\providers\zbar.dll
```

On Unix, omitted paths use the standard library names; explicit paths must be
absolute. Providers and their dependencies come from trusted local configuration.

`--device DEVICE` overrides `[qr-rust] DEVICE`. Linux defaults to `/dev/video0`;
other platforms require a camera identifier. Identifiers are at most 4096
non-NUL bytes. `-s` or `--silent` disables `DISPLAY`, which defaults to `YES`.

| `[qr-rust]` setting | Default |
| --- | --- |
| `INPUT_BYTES` | 16777216 |
| `MAX_WIDTH`, `MAX_HEIGHT` | 8192 |
| `MAX_PIXELS` | 16777216 |
| `SYMBOL_BYTES` | 65536 |
| `CAMERA_POLL_MS` | 25 |
| `CAMERA_WIDTH`, `CAMERA_HEIGHT` | 640, 480 |
| `TOTAL_TIMEOUT` | 5 minutes |

`--timeout` overrides `TOTAL_TIMEOUT`; it must be positive and at most one day.
[Provider limits](../../adapters/qr-std/src/types.rs) and the configured
[URI limits and stop grace](../gnunet-uri/CONFIGURATION.md) also apply.

## Ownership and cancellation

One deadline covers file or camera acquisition, decoding and handler exit.
The camera closes before the handler starts. A missing provider, decoding
failure or absent symbol is an error. See the [provider contracts](../../adapters/qr-std/README.md)
for blocking operations, buffer ownership and cleanup.
