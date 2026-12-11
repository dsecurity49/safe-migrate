-- forbid: require-statement-timeout chain-conflict
SET statement_timeout = '30s';
ALTER TABLE public.test_table ADD COLUMN extra_st text;
