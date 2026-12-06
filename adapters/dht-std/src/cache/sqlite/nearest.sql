SELECT key
FROM cache
WHERE (?2 = 0 OR kind = ?2) AND expires >= ?3
  AND length(payload) + length(path) + coalesce(length(truncated), 0) <= ?4
GROUP BY key
ORDER BY cache_xor(key, ?1)
LIMIT ?5
