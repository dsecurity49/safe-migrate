BEGIN;
SET LOCAL lock_timeout = '2s';
ALTER TABLE payments ADD COLUMN ref_a text;
ALTER TABLE order_items ADD COLUMN ref_b text;
COMMIT;
