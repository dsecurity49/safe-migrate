BEGIN;
SET LOCAL lock_timeout = '2s';
ALTER TABLE orders ADD COLUMN slow_flag boolean DEFAULT false;
SELECT pg_sleep(5);
COMMIT;
