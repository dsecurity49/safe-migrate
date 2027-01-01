BEGIN;
SET LOCAL lock_timeout = '2s';
ALTER TABLE payments ADD COLUMN archived boolean DEFAULT false;
DELETE FROM payments WHERE status = 'failed';
COMMIT;
