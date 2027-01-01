BEGIN;
SET LOCAL lock_timeout = '2s';
ALTER TABLE users ADD COLUMN badge text;
UPDATE users SET badge = 'v1' WHERE status = 'active';
COMMIT;
