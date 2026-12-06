FROM (
    SELECT key, ('x' || encode(key, 'hex'))::BIT(512)
                # ('x' || encode($1::BYTEA, 'hex'))::BIT(512) AS distance
    FROM pg_temp.gnunet_dht_cache
    WHERE ($2 = 0 OR kind = $2) AND expires >= $3
      AND ($5::BIGINT IS NULL OR octet_length(payload) + octet_length(path)
          + coalesce(octet_length(truncated), 0) <= $5)
    GROUP BY key
    ORDER BY distance
    LIMIT $6
) n JOIN pg_temp.gnunet_dht_cache c USING (key)
WHERE ($2 = 0 OR c.kind = $2) AND c.expires >= $3
ORDER BY n.distance, c.expires DESC, c.id
LIMIT $4
