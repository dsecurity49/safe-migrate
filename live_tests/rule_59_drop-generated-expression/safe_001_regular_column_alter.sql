-- forbid: drop-generated-expression chain-conflict
SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE public.test_table ADD COLUMN notes_gen text;
