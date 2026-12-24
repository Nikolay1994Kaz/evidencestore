\set c random(1, 50000)
BEGIN;
SELECT coalesce((SELECT id FROM orders WHERE customer_id = :c ORDER BY id DESC LIMIT 1), 1) AS oid \gset
WITH u AS (UPDATE orders SET status = 'paid' WHERE id = :oid RETURNING id) , p AS (INSERT INTO payments(order_id, amount) SELECT id, 100 FROM u RETURNING 1) INSERT INTO tx_log(src, changes) SELECT 'pay', 2 * count(*) FROM u;
COMMIT;
