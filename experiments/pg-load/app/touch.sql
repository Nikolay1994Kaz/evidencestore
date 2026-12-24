\set c random(1, 50000)
BEGIN;
UPDATE customers SET last_seen = now(), visits = visits + 1 WHERE id = :c;
INSERT INTO tx_log(src, changes) VALUES ('touch', 1);
COMMIT;
