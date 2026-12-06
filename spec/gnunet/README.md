# Protocol contracts

| Start here | Purpose |
| --- | --- |
| [Compatibility policy](compatibility.md) | C reference versions, external requirements and implementation freedom |
| [External release criteria](external/RELEASE.md) | Executable completion gate and evidence requirements |
| [External inventory](external/README.md) | Operations, profiles, production entry points and coverage |

## Authority and inventories

[conformance.json](conformance.json) records subsystem/foundation requirements
and source anchors. The [C API inventory](api/README.md) supports discovery.
[evidence.schema.json](evidence.schema.json) describes the original component
report format, separately from the current external-release schema.

## Checks

Use `cargo xtask check-external-contracts` to verify the inventory. See the
[test guide](../../tests/README.md) for component and C comparison commands.
