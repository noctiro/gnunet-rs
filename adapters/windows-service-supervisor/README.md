# Windows service supervision

## Interfaces

`launch` creates a service in a caller-owned child registry. The original
process must connect and report readiness before the parent releases its
activation resources. See the [startup protocol](../service-startup/README.md#windows-supervised-creation).

`detach(runtime, activation)` re-executes the current service with its
arguments, working directory and environment. Call it outside an asynchronous
context. A launch or readiness failure triggers retirement of the original
child. If retirement also fails, `DetachFailure` retains the registry and
activation owners for `retry_retirement`; dropping it never kills or waits
for the child.
