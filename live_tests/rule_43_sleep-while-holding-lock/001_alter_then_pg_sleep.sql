-- expect: sleep-while-holding-lock
-- forbid: chain-conflict
BEGIN;
ALTER TABLE public.test_table ADD COLUMN sleep_col text;
SELECT pg_sleep(1);
COMMIT;
