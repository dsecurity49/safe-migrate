-- forbid: unmerged-table-rewrite chain-conflict
SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE public.test_table
    ALTER COLUMN name TYPE integer USING 1,
    ALTER COLUMN status TYPE integer USING 1;
