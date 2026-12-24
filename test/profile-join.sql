\set aid random(1, 100000 * :scale)
SELECT a.aid, a.abalance, b.bbalance, count(t.tid) AS tellers FROM pgbench_accounts a JOIN pgbench_branches b ON b.bid = a.bid LEFT JOIN pgbench_tellers t ON t.bid = b.bid AND t.tbalance >= 0 WHERE a.aid IN (:aid, 1, 2, 3) AND a.abalance > -1000000 AND (b.bbalance IS NOT NULL OR a.filler = 'x') GROUP BY a.aid, a.abalance, b.bbalance ORDER BY a.aid LIMIT 10;
