BEGIN;
ALTER TABLE users ADD COLUMN slow_col text;
SELECT pg_sleep(2);
COMMIT;
