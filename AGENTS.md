# Working on GNUnet Rust

Build a complete native Rust implementation of GNUnet. Interoperate in both
directions with official C peers, clients and services. Use GNUnet C as a
reference, never as a production backend.

Match the [official baseline](spec/gnunet/compatibility.md#reference-versions)
for wire formats, public IPC, public data and observable behavior, including
failures and recovery. Choose Rust internals for clarity and performance.
Extend capabilities without changing defaults or adding private wire modes.

For open-ended work, take the highest-impact actionable gap in
[Implementation status](IMPLEMENTATION_STATUS.md). Record confirmed upstream
blockers there with the affected version, direction and condition for resuming
work. Continue with independent tasks.

## Design and ownership

- Trace the operation from its production entry point through the
  [layers](ARCHITECTURE.md#layers). Fix the model where it first loses
  required context or permits an invalid combination.
- Model independent choices separately. Validate stable constraints once at
  the owning boundary. Carry the result in checked types, using enum variants
  for mutually exclusive states.
- Give each shared rule one owner. Before branching, identify the fact that
  changes the required behavior. Keep the branch local to that operation.
- Keep wire constants with codecs, protocol rules in engines, OS facts in
  adapters, deployment defaults at startup and budgets with resource owners.
- Recheck live authority before I/O. Track delivery and cleanup separately.
  Canceling a wait leaves the operation intact. On cancellation or recovery,
  the operation's owner finishes or transfers outstanding work.
- Split modules by responsibility. Reserve crates and features for capabilities
  consumers select separately. Seek independent review for unclear ownership,
  recurring fixes or major dependency choices.

## Performance and memory

- Choose data structures for the access pattern. Check how work and memory
  scale with input size and concurrency, and what stays allocated after bursts.
- Bound pending work by count and retained bytes. Check capacity before
  allocating or encoding payloads. Apply backpressure at the limit.
- Borrow for inspection, move buffers between owners and reuse storage on hot
  paths. Charge zero-copy views for the backing allocations they keep alive.
  Copy a small slice when retaining its backing would exceed the budget.
- Measure latency, throughput or peak memory on the same
  [workload](tools/performance/README.md) before claiming a gain.

## Reuse and upgrades

- Before implementing a capability, check the workspace, standard library and
  maintained crates for existing solutions. Weigh API fit, maintenance, license,
  MSRV, target support, transitive dependencies, build time and runtime cost.
- When upgrading Rust or a dependency, read upstream release notes for the
  full upgrade range. Check fixes, new APIs and changed defaults against actual
  call sites. Adopt useful improvements and remove superseded code.
- Share versions in the workspace and select features at the consumer. Follow
  the [update procedure](tools/README.md#dependency-updates) for cooldowns and
  lockfiles. Check affected production targets and features. Extend the
  [architecture checks](tools/README.md#architecture-checks) for new rules.

## Verification

- Test observable success and failure paths. Reuse cases across implementations
  of the same contract. Test differences at the boundary that owns them.
- Run the [smallest applicable profile](tests/README.md#verification-commands).
  Use one local build job when resources are tight; leave heavy runs to CI.
- Fix lint causes. Justify [exceptions](ARCHITECTURE.md#lint-exceptions) on the
  smallest item and run Clippy where they apply. Replace deprecated APIs;
  never suppress deprecation warnings.
- Reuse verified inputs while their owner can guarantee they are unchanged.
  Keep CI artifacts for downstream jobs, releases or failure diagnosis.
  Store generated evidence under `target/`.
- Remove source gaps once production paths and focused checks pass. Track
  platform runs and C interoperability in
  [release acceptance](spec/gnunet/external/RELEASE.md).

## Documentation

Write in English with one H1 per page. Lead with the reader's task or decision.

- Keep orientation in the root README, usage in component guides, API contracts
  in rustdoc and shared design in [Architecture](ARCHITECTURE.md).
- Explain each contract or procedure once and link to it elsewhere. Add a page
  only for a distinct task that existing guides cannot serve.
- State current behavior directly. Include defaults, limits and caveats when
  they change a choice, expected result or next step. Omit progress logs.
- Remove stale or duplicate text. Preserve prerequisites, commands, expected
  results and recovery steps. Check relative links and anchors.
