-- forbid: require-lock-timeout chain-conflict
SET lock_timeout = '2s';
ALTER TABLE public.test_table ADD COLUMN extra_lt text;
