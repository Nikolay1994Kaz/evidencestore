\set c random(1, 50000)
SELECT c.name, o.id, o.total, o.status FROM customers c LEFT JOIN orders o ON o.customer_id = c.id WHERE c.id = :c ORDER BY o.id DESC LIMIT 20;
