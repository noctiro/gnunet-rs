FROM pg_temp.gnunet_dht_cache c
WHERE c.key = $1 AND ($2 = 0 OR c.kind = $2) AND c.expires >= $3
ORDER BY c.expires DESC, c.id
LIMIT $4
