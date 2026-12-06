# Native ABD client

`gnunet-abd-client-host` sends one collect or verify request to the
[ABD service](../abd-std/README.md) over official IPC. The installed
[`gnunet-abd` command](../../apps/gnunet-abd/README.md) uses this client.

## Driving a request

Construct a `Client` with the selected endpoint, request, limits, and deadline.
Drive it with `drive` or `poll_progress` from an entered Tokio I/O and time
runtime. The caller owns the task. The client reports write progress,
intermediate chain records, and the terminal response.

Read and write progress remain independent while a request is partly written.
The client accepts a response only after writing the whole request and
checking its request ID, wire shape, and record limits. Large responses
transfer their receive allocation; short responses are copied from the
connection's reusable buffer. Both use zeroizing storage.

Dropping a wait preserves the connection and its cursors. Call `close` to
cancel the request and retire its connection. A loss receipt preserves the
observed byte counts and source identity. After attachment, retry requires a
new client; an exposed request is never replayed automatically.
