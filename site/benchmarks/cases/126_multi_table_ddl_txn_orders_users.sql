BEGIN;
SET LOCAL lock_timeout = '2s';
ALTER TABLE orders ADD COLUMN tag_a text;
ALTER TABLE users ADD COLUMN tag_b text;
COMMIT;
