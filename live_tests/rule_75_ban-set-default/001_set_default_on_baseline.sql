-- expect: ban-set-default
-- forbid: chain-conflict
ALTER TABLE public.test_table ALTER COLUMN id SET DEFAULT 1;
