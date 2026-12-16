-- forbid: replicated-table-breaking-ddl chain-conflict
ALTER TABLE public.child_table DROP COLUMN test_table_id;
