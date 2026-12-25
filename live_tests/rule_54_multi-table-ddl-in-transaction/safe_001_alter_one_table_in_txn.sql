-- forbid: multi-table-ddl-in-transaction chain-conflict
BEGIN;
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '30s';
ALTER TABLE public.test_table ADD COLUMN notes_a text;
ALTER TABLE public.test_table ADD COLUMN notes_b text;
COMMIT;
