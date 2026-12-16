-- expect: require-lock-timeout
-- forbid: chain-conflict
ALTER TABLE public.test_table ADD COLUMN extra_lt text;
