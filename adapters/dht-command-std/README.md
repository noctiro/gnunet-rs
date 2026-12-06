# DHT command runtime

The [DHT commands](../../apps/gnunet-dht/README.md) transfer their captured
process startup to `get`, `put`, `monitor` or `hello`. Each entry accepts only
its own request type. The runtime owns the configured [DHT client](../dht-client-std/README.md),
Resolver, output and cancellation until shutdown.

## Command dependencies

The `query` feature provides key decoding for GET, PUT and MONITOR, plus the
route options shared by GET and PUT. GET supplies the identity loader and
route verifier; HELLO supplies the signed URL offer operation.
