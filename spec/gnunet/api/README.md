# C API source inventory

Use this inventory to locate versioned C declarations, operation candidates
and historical Rust mappings. For acceptance, see the
[external release criteria](../external/RELEASE.md).

| File | Contents |
| --- | --- |
| [catalog.json](catalog.json) | Version, source/profile metadata and inventory references |
| [declarations.json](declarations.json) | Compiler-derived declarations |
| [operations.json](operations.json) | Reviewed operation candidates and behavior cases |
| [statistics.json](statistics.json) | STATISTICS-specific inventory |
| [catalog.schema.json](catalog.schema.json) | Inventory schema |

```sh
cargo xtask check-api-inventory
```

See the [capture and import steps](../../../tools/README.md#c-api-inventory)
for regeneration and compiler inputs.
