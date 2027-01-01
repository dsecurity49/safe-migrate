BEGIN;
SET LOCAL lock_timeout = '2s';
ALTER TABLE orders ADD COLUMN label text;
UPDATE orders SET label = 'migrated';
COMMIT;
