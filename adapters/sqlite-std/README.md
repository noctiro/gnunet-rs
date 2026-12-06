# Persistent SQLite storage

`gnunet-sqlite-host` opens a private database for one service worker. It
holds the exclusive rollback journal lease from recovery through shutdown.
Services provide their own row limits, schema definitions and SQL operations.

Open an absolute filename in a directory private to the service account.
Ancestors must be administered by trusted owners: SQLite's VFS opens by name.
The adapter checks the parent identity and refuses symlinks and special entries
at the database and journal names. Use a distinct database from the C daemon.

`Schema::ensure` admits the service's exact schema and version, or initializes
a vacant database if allowed. Write initial service rows in that same
transaction. `Exclusive::write` settles each mutation before the service
publishes state or replies. When failure leaves the outcome unknown, the owner
fences further access; close and recover before admitting new requests.
