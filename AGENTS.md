# Working on GNUnet Rust

## Choose the work

Take the highest-impact actionable gap in [Implementation status](IMPLEMENTATION_STATUS.md).
Trace the installed command, service or SDK operation to its owner. Match the
[official baseline](spec/gnunet/compatibility.md#reference-versions) for wire formats,
IPC, public data and operation semantics. Keep protocol and implementation separate.
Record an external blocker's version, direction and resumption condition, then
continue independent work.

## Design at the owning layer

- Follow the [architecture](ARCHITECTURE.md) through success, cancellation and
  recovery. Validate at the boundary and make context mandatory in the checked
  value or state. The resource owner sets limits and handles release.
- Split files by responsibility. Share repeated decisions at the existing owner;
  add a crate or feature for a distinct consumer capability. Keep wire constants
  with their codecs, native facts in adapters and tunable budgets with their owner.
- Follow bytes through hot paths. Borrow for inspection and move existing storage
  across ownership boundaries. Count the full backing a queued view retains.
  Measure before claiming throughput or memory gains.
- Reuse existing code and facilities. Check API, maintenance, license, target
  support, MSRV and cost before changing a dependency. Request an independent
  review when ownership is unclear, a fix recurs, or a dependency choice is material.

## Verify the change

- Check changed behavior and its failure path with the
  [smallest applicable profile](tests/README.md#verification-commands).
  Use one local build job when resources are tight; leave heavy runs to CI.
- Retain CI artifacts for downstream jobs, release handoffs or failure diagnosis.
  Reuse checked inputs while their owner can guarantee they have not changed.
- Check the affected production root's target, features and
  [lockfiles](tools/README.md#dependency-updates) for dependency changes.
  Extend the [architecture checks](tools/README.md#architecture-checks) for
  dependency rules CI can enforce.
- Fix the cause of a lint where possible. Keep a justified
  [exception](ARCHITECTURE.md#lint-exceptions) on the smallest item and run Clippy
  on profiles that select it. Replace deprecated APIs in the owning layer;
  never suppress the deprecation lint.
- Remove a source gap when its production path and focused checks pass.
  Track platform runs and C interoperability in
  [release acceptance](spec/gnunet/external/RELEASE.md).

## Documentation

Write in English with one H1. Document what a reader needs to use, change or
verify the component.

- Update the document that owns a shared contract, setting or procedure. Link
  to it from other guides and indexes. Add a page only for a distinct reader task
  that the existing guide cannot serve.
- Explain inputs, defaults, limits, outcomes and recovery when they matter.
  Link to source, rustdoc or a test for implementation details. Omit module tours,
  fixture walkthroughs, completed milestones and repeated disclaimers. Keep
  unique prerequisites, commands and expected results when merging pages.
- Keep source gaps in [Implementation status](IMPLEMENTATION_STATUS.md), shared
  design in [Architecture](ARCHITECTURE.md), and runtime and C interoperability
  criteria in [release acceptance](spec/gnunet/external/RELEASE.md). Keep generated
  evidence under `target/` and omit pending verification from component READMEs.
- Delete stale or superseded text in the same change. Use relative links and
  check paths and anchors when moving or removing documentation.
