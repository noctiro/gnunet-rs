# gnunet-communicator-http3

Runs the official HTTP/3 communicator through the shared native PROGRAM,
PILS identity source, TRANSPORT IPC and STATISTICS publisher.

## Usage

```sh
gnunet-communicator-http3 -c gnunet.conf
```

## Configuration and constraints

`[communicator-http3] BINDTO` selects the numeric local endpoint. `KEY_FILE` and
`CERT_FILE` default independently to `https.key` and `https.crt` in the
program's working directory. When either file is missing, startup generates a
matching PEM pair at the selected paths. Existing complete pairs are loaded
without rotation. The configured services must already be running. Standard
PROGRAM options select configuration and logs.
To create or rotate those files explicitly, use
[`gnunet-transport-certificate-creation`](../gnunet-transport-certificate-creation/README.md).

See the [host contract](../../adapters/quic-communicator-std/README.md) for
resource limits, TLS/ALPN and identity semantics, native platform requirements
and original-source recovery.
