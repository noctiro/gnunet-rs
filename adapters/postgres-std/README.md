# Native PostgreSQL connections

`gnunet-postgres-host` reads a GNUnet backend's connection settings and opens
one Rust PostgreSQL session. The service owns that session, its SQL schema
and transactions. Use a direct connection or a session-mode pool for a
service that holds session-scoped advisory locks.

## Configure a connection

Set `CONFIG` in the service's PostgreSQL section to a PostgreSQL URI or
keyword string. Without a host or address, the adapter uses the Unix socket
in `/tmp` on Unix and TCP `localhost` on Windows. Specify an explicit
`host=/path/to/socket-directory` when the database uses a different directory.
If no login role is supplied, the driver uses the operating system account
that opens the connection.

Use `sslmode=require` for a TCP deployment that requires encryption. The
adapter checks the server certificate and name (or IP address) against the
bundled Mozilla roots. `hostaddr` can select the dial address while `host`
retains the certificate identity.

For a private CA, standard libpq settings such as
`host=db.example sslmode=verify-full sslrootcert=/etc/postgresql/ca.pem`
select a PEM bundle and verify the server against the explicit `host`.
The same settings work in a PostgreSQL URI, with reserved characters
percent-encoded. With no explicit bundle, `verify-full` reads
`.postgresql/root.crt` in the effective user's Unix home or
`%APPDATA%\postgresql\root.crt` on Windows. Startup requires a usable
bundle. The GNUnet setting `TLS_ROOT_FILE` can select a private bundle
for `require` or `verify-full`; configure only one root file option.

TCP `sslmode=prefer` may fall back to plaintext when the server declines
TLS; `sslmode=disable` is plaintext. For a Unix socket, `verify-full` does
not enable TLS; authentication follows the server's `pg_hba.conf`.

`OPERATION_TIMEOUT` defaults to 5 seconds and accepts GNUnet durations
from 1 ms to 5 min. Connection (including address and server selection) and
storage initialization each have their own deadline of this length. A smaller
`connect_timeout` in `CONFIG` still applies to individual dial attempts.
Protect configuration files that hold credentials. Settings and connection
errors omit their contents.

The driver does not read libpq service files, password files, or `PG*`
environment settings. It rejects unsupported settings such as libpq client
certificates, GSS/SSPI, `sslmode=verify-ca`, and `sslrootcert=system`.

## Own the session

On a Tokio runtime, `Session::open` acquires a session-level writer lease
and runs the backend's initialization. `Session::connect` opens a session
for operations that need no lease. Use `Session::connect_cancellable` when
a stop signal must interrupt startup. Its `None` result confirms that any
driver started by the attempt has been joined. A synchronous storage thread
uses `BlockingSession`, which drives the same session on a private runtime.

Pass nonmutating SQL to `read` and transaction steps to `write`. The caller
publishes a mutation only after `write` returns its committed result. A
deadline or a cancelled turn retires the original connection; if COMMIT may
have reached the server, the error identifies the unknown outcome. Reopen
and recover before additional mutations. Dropping an idle session releases
its driver and writer lease without waiting for a server acknowledgement.
