-- expect: compound-alter-mixed-locks
-- forbid: chain-conflict
SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE public.test_table
    ADD COLUMN extra_flag boolean,
    ALTER COLUMN name SET STATISTICS 200;
