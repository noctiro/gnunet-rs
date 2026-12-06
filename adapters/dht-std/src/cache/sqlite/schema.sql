CREATE TABLE cache (
    id INTEGER PRIMARY KEY,
    key BLOB NOT NULL CHECK (length(key) = 64),
    kind INTEGER NOT NULL CHECK (kind != 0),
    hash BLOB NOT NULL CHECK (length(hash) = 64),
    payload BLOB NOT NULL,
    expires INTEGER NOT NULL,
    opts INTEGER NOT NULL,
    path BLOB NOT NULL,
    truncated BLOB CHECK (length(truncated) = 32),
    routing_identity BLOB CHECK (length(routing_identity) = 32),
    proximity INTEGER NOT NULL CHECK (proximity BETWEEN 0 AND 512)
) STRICT;
CREATE INDEX cache_lookup ON cache (key, expires DESC, id);
CREATE INDEX cache_hash ON cache (key, kind, hash);
CREATE INDEX cache_evict ON cache (proximity, expires, id);
CREATE INDEX cache_expires ON cache (expires);
