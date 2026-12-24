\set c random(1, 50000)
\set p1 random(1, 1600)
\set p2 :p1 + random(1, 1600)
\set p3 :p2 + random(1, 1600)
BEGIN;
INSERT INTO orders(customer_id, status, total) VALUES (:c, 'new', 100) RETURNING id AS oid \gset
INSERT INTO order_items(order_id, product_id, qty, price) VALUES (:oid, :p1, 1, 10), (:oid, :p2, 2, 20), (:oid, :p3, 1, 50);
UPDATE products SET stock = stock - 1 WHERE id = :p1;
UPDATE products SET stock = stock - 2 WHERE id = :p2;
UPDATE products SET stock = stock - 1 WHERE id = :p3;
INSERT INTO tx_log(src, changes) VALUES ('order', 7);
COMMIT;
