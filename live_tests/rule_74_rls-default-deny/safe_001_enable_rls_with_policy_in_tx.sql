-- forbid: rls-default-deny chain-conflict
BEGIN;
ALTER TABLE public.test_table ENABLE ROW LEVEL SECURITY;
CREATE POLICY p_tenant ON public.test_table FOR SELECT USING (id > 0);
COMMIT;
