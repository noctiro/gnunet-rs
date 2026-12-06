SELECT key, kind, opts, expires, hash, payload, path, truncated, routing_identity
FROM cache
WHERE key = ?1 AND (?2 = 0 OR kind = ?2) AND expires >= ?3
  AND length(payload) + length(path) + coalesce(length(truncated), 0) <= ?4
ORDER BY expires DESC, id
LIMIT ?5
