//! Bootstrap a versioned Rust schema or check the existing writer's authority.

use super::{Error, Fault, MAX_VALUE_BYTES, get, signed};
use tokio_postgres::{Transaction, types::Type};

const MARKER: &str = "GNUnet Rust DATASTORE schema v1";

pub(super) async fn check(db: &Transaction<'_>) -> Result<bool, Error> {
    let writable = db.query_one(
        "SELECT NOT pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off' AS writable",
        &[],
    ).await.map_err(|source| Error::database("database-writable", source))?;
    if !get::<bool>(&writable, "writable")? {
        return Err(Error::new("database-writable", Fault::InvalidInput));
    }
    let existing = db
        .query_opt(
            "SELECT coalesce(\
             c.relkind = 'r' AND c.relpersistence = 'p' AND c.relowner = n.nspowner \
             AND NOT c.relrowsecurity AND obj_description(c.oid, 'pg_class') = $1 \
             AND has_schema_privilege(n.oid, 'USAGE') \
             AND has_table_privilege(c.oid, 'SELECT') AND has_table_privilege(c.oid, 'INSERT') \
             AND has_table_privilege(c.oid, 'UPDATE') AND has_table_privilege(c.oid, 'DELETE') \
             AND has_table_privilege(c.oid, 'TRUNCATE') \
             AND has_sequence_privilege(\
                 pg_get_serial_sequence('gnunet_rust_datastore_v1.rows', 'uid'), 'USAGE, UPDATE'), \
             false) AS valid \
         FROM pg_namespace AS n LEFT JOIN pg_class AS c \
                ON c.relnamespace = n.oid AND c.relname = 'rows' \
         WHERE n.nspname = 'gnunet_rust_datastore_v1'",
            &[&MARKER],
        )
        .await
        .map_err(|source| Error::database("inspect-schema", source))?;
    let created = if let Some(row) = existing {
        if !get::<bool>(&row, "valid")? {
            return Err(Error::new(
                "schema-identity-or-permissions",
                Fault::Conflict,
            ));
        }
        false
    } else {
        create(db).await?;
        true
    };
    // Verify the deployed column types used by the protocol queries without
    // reading any payloads. The schema owner can grant a worker access without
    // granting it DDL privileges or membership in the owning role.
    let projection = db.prepare(
        "SELECT uid, key, digest, kind, priority, anonymity, replication, expiration, value, value_bytes \
         FROM gnunet_rust_datastore_v1.rows",
    ).await.map_err(|source| Error::database("schema-projection", source))?;
    let types = [
        Type::INT8,
        Type::BYTEA,
        Type::BYTEA,
        Type::INT8,
        Type::INT8,
        Type::INT8,
        Type::INT8,
        Type::INT8,
        Type::BYTEA,
        Type::INT4,
    ];
    if !projection
        .columns()
        .iter()
        .map(|column| column.type_())
        .eq(types.iter())
    {
        return Err(Error::new("schema-column-types", Fault::Conflict));
    }
    Ok(created)
}

async fn create(db: &Transaction<'_>) -> Result<(), Error> {
    let uid_min = signed(1);
    let max_u32 = u32::MAX;
    db.batch_execute(&format!(
        "CREATE SCHEMA gnunet_rust_datastore_v1;
         CREATE TABLE gnunet_rust_datastore_v1.rows (
             uid bigint GENERATED ALWAYS AS IDENTITY (MINVALUE {uid_min} START WITH {uid_min})
                 PRIMARY KEY CHECK (uid >= {uid_min}),
             key bytea NOT NULL CHECK (octet_length(key) = 64),
             digest bytea NOT NULL CHECK (octet_length(digest) = 32),
             kind bigint NOT NULL CHECK (kind BETWEEN 0 AND {max_u32}),
             priority bigint NOT NULL CHECK (priority BETWEEN 0 AND {max_u32}),
             anonymity bigint NOT NULL CHECK (anonymity BETWEEN 0 AND {max_u32}),
             replication bigint NOT NULL CHECK (replication BETWEEN 0 AND {max_u32}),
             expiration bigint NOT NULL,
             value bytea NOT NULL CHECK (octet_length(value) <= {MAX_VALUE_BYTES}),
             value_bytes integer GENERATED ALWAYS AS (octet_length(value)) STORED);
         COMMENT ON TABLE gnunet_rust_datastore_v1.rows IS '{MARKER}';
         CREATE INDEX lookup_key ON gnunet_rust_datastore_v1.rows (key, uid);
         CREATE INDEX lookup_kind ON gnunet_rust_datastore_v1.rows (kind, uid);
         CREATE INDEX lookup_key_kind ON gnunet_rust_datastore_v1.rows (key, kind, uid);
         CREATE INDEX zero_anonymity ON gnunet_rust_datastore_v1.rows (kind, uid)
             WHERE anonymity = 0;
         CREATE INDEX identity_candidates ON gnunet_rust_datastore_v1.rows (key, digest);
         CREATE INDEX expiry_order ON gnunet_rust_datastore_v1.rows (expiration, uid);
         CREATE INDEX retention_order ON gnunet_rust_datastore_v1.rows (priority, expiration, uid);
         CREATE INDEX replication_order ON gnunet_rust_datastore_v1.rows (replication, uid)"
    ))
    .await
    .map_err(|source| Error::database("initialize-schema", source))
}
