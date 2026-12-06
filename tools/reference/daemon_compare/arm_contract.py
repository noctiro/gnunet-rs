"""Checks retained by the explicit ARM management comparison."""

# Client, manager, managed STATISTICS service and optional Rust launch helper.
ACTORS = {
    "C-to-Rust": ("c_client", "rust_service", "rust_statistics", "rust_helper"),
    "Rust-to-C": ("rust_client", "c_service", "c_statistics", None),
}

_GENERATIONS = ("initial", "restarted")
_STARTS = ("initial-start", "restart-child", "restarted-start")
_RETIREMENTS = ("stop", "initial-shutdown", "restarted-shutdown")
ARM_CHECKS = frozenset(
    {"configuration-unchanged", "owned-runtime-removed", "after-stop-list-status"}
    | {f"{generation}-{check}" for generation in _GENERATIONS
       for check in ("arm-listening", "list-status", "shutdown-arm-exit", "shutdown-arm-socket-removed")}
    | {f"{start}-{check}" for start in _STARTS
       for check in ("silent", "managed-child", "managed-executable", "list-status")}
    | {f"{stop}-{check}" for stop in _RETIREMENTS
       for check in ("silent", "child-retired", "statistics-socket-removed")}
    | {f"{query}-statistics-readback" for query in (*_GENERATIONS, "after-child-restart")}
)
