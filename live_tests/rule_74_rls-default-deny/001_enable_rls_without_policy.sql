-- expect: rls-default-deny
-- forbid: chain-conflict
ALTER TABLE public.test_table ENABLE ROW LEVEL SECURITY;
