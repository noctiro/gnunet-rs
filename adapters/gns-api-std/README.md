# Name-based GNS client API

`gnunet-gns-api-host::lookup::Lookup` composes the existing GNS and IDENTITY native clients. The low-level `gnunet-gns-client-host` keeps its original isolated dependency graph and exposes caller-driven polling. Configuration and name selection belong to this API layer; the standard `gnunet-gns` PROGRAM is a consumer.

## Name selection

Selection follows the pinned public contract: a typed public-key final label first, then the longest configured `[gns] .suffix`, then the IDENTITY longest dot-boundary suffix result. Removing a complete suffix selects `@`. Invalid selected configuration is an error. Only a IDENTITY no-match result is `Outcome::NotGns`; an empty GNS answer remains `Outcome::Answer`. Service failure, cancellation and timeout retain their causes. Identity-selected single labels use NO_DHT, and multiple labels use LOCAL_MASTER; direct-key and configured routes retain the caller policy.

## Request lifecycle

The caller supplies the GNS and IDENTITY instances, endpoints sharing one clock,
a configuration snapshot, request, limits and bounds. `Bounds::Bounded` carries
the caller's validated logical and native deadline pair through both lookup
phases. `Bounds::Forever` has no overall timer; both clients still enforce their
connection, frame and I/O budgets. The caller drives or cancels the lookup and
receives the actual outcome and cleanup report.

After a recoverable GNS MQ loss, the API continues driving its private raw client only when that client still owns the same original live query. The raw client has already retired the old MQ and scheduled its retry before returning this event. The API transfers the loss cause as existing nonterminal progress; its fixed-size report retains the last epoch/count. It creates no new lookup and renews neither deadline. Cancellation, lost-query, unavailable-source, clock and timeout failures retain their terminal cleanup. The standard command, DNS2GNS and proxy consumers continue the same lookup on this event; an MQ loss does not select ordinary DNS fallback.

The selected GNS service resolves and authenticates records.
