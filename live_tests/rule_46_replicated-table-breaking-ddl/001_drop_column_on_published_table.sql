-- expect: replicated-table-breaking-ddl
-- forbid: chain-conflict
ALTER TABLE public.test_table DROP COLUMN status;
