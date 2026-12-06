# Conversation interoperability

This profile compares a C caller with a Rust callee without audio.

## Build the C reference

`conversation_build.py` builds the official v0.29.1 programs using local
dependencies and a private Meson prefix.

```sh
python3 tools/reference/conversation_build.py \
  --request /path/to/build-request.json \
  --approval /path/to/build-approval.json \
  --output /tmp/fresh-conversation-build
```

Specify the official revisions, tool and input hashes, dependency roots and
compiler environment. Set `meson_targets` to the JSON array from
`python3 tools/reference/conversation_build.py --print-targets`. Set `jobs`
between 1 and 16 and `build_seconds` for the whole build. The approval must
bind the request, builder, stager and [participant definitions](conversation_profile.py)
(`profile_module_sha256`), and include `selected-target-compile-link`.

The stager uses Meson's installed-target metadata and the linked Mach-O/ELF
dependencies, including sonames, plugins and generated defaults. Use the
resulting build index in the runtime manifest.

## Invocation

```sh
python3 tools/reference/conversation_daemons.py \
  --manifest /path/to/manifest.json \
  --approval /path/to/approval.json \
  --output /tmp/fresh-conversation-evidence \
  --phase no-device
```

The default is `--cadet-backend c`. To test Rust CADET, pass
`--cadet-backend rust` with the matching manifest.

## Inputs

The manifest supplies the native C and Rust build indexes, artifacts and
configuration. Set `gns_probe` to `rust-normal-cli-with-owned-c-arm` and
include `c.service.arm`. The runtime approval must bind the manifest and
controller and include `caller-arm-empty-service-catalog`. Its
`profile_module_sha256` and the C build index must
match the [participant definitions](conversation_profile.py).

## Runtime and observations

Two private nodes use Unix IPC and loopback TCP. The caller's ARM has an empty
`GNUNET_BASE_CONFIG`. While ARM is running, `gnunet-gns` must return the exact
stored PHONE record. The comparison records lookup, call dispatch, ringing,
cancellation and shutdown. Each CADET backend has independent results.
