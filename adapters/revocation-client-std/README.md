# Official REVOCATION native client

`gnunet-revocation-client-host` runs one QUERY or REVOKE on a dedicated
Unix or TCP connection. Pass a caller-owned `Instance`, `EndpointSource`,
absolute `Deadlines` and finite `Limits` to `Client::query` or `Client::revoke`.
Construction reserves the clock subscription; polling drives the connection.

| Reply | Status 0 | Status 1 |
| --- | --- | --- |
| QUERY | Revoked | Valid |
| REVOKE | Accepted | Failed |

REVOKE uses the reference daemon's actual status values. Unknown statuses
remain raw. The client accepts the expected eight-byte reply only after the
full request is sent.

Dropping a polling future leaves its cursors intact. Canceling the operation
closes its connection. A sent REVOKE without a reply has an unknown outcome
and is never replayed. Native send and reply deadlines stay fixed while the
logical clock changes.
