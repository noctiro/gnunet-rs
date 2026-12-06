CREATE SCHEMA gnunet_rust_namestore_v1;

CREATE TABLE gnunet_rust_namestore_v1.version (
    owned boolean PRIMARY KEY CHECK (owned),
    format smallint NOT NULL CHECK (format = 2),
    generation bigint NOT NULL CHECK (generation <> '-9223372036854775808'::bigint)
);

CREATE TABLE gnunet_rust_namestore_v1.rows (
    serial bigint PRIMARY KEY CHECK (serial <> '-9223372036854775808'::bigint),
    zone_key bytea NOT NULL CHECK (octet_length(zone_key) = 36),
    label bytea NOT NULL CHECK (octet_length(label) <= 255),
    record_count integer NOT NULL CHECK (record_count BETWEEN 0 AND 65535),
    record_data bytea NOT NULL CHECK (octet_length(record_data) <= 65535),
    editor_hint bytea CHECK (octet_length(editor_hint) BETWEEN 1 AND 65534),
    withdrawal bigint CHECK (withdrawal <> '-9223372036854775808'::bigint),
    CHECK (record_count > 0 OR (withdrawal IS NOT NULL AND editor_hint IS NULL)),
    UNIQUE (zone_key, label)
);
