CREATE TEMPORARY TABLE gnunet_dht_cache (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    key BYTEA NOT NULL CHECK (octet_length(key) = 64),
    kind INTEGER NOT NULL,
    hash BYTEA NOT NULL CHECK (octet_length(hash) = 64),
    payload BYTEA NOT NULL,
    expires BIGINT NOT NULL,
    opts INTEGER NOT NULL,
    path BYTEA NOT NULL,
    truncated BYTEA CHECK (octet_length(truncated) = 32),
    routing_identity BYTEA CHECK (octet_length(routing_identity) = 32),
    proximity SMALLINT NOT NULL CHECK (proximity BETWEEN 0 AND 512)
);
CREATE INDEX gnunet_dht_cache_lookup
    ON gnunet_dht_cache (key, expires DESC, id);
CREATE INDEX gnunet_dht_cache_hash
    ON gnunet_dht_cache (key, kind, hash);
CREATE INDEX gnunet_dht_cache_evict
    ON gnunet_dht_cache (proximity, expires, id);
CREATE INDEX gnunet_dht_cache_expires
    ON gnunet_dht_cache (expires);
