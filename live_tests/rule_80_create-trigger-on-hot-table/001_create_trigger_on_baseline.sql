-- expect: create-trigger-on-hot-table
-- forbid: chain-conflict
CREATE FUNCTION public.trg_audit_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;
CREATE TRIGGER trg_hot_audit AFTER INSERT ON public.test_table FOR EACH ROW EXECUTE FUNCTION public.trg_audit_fn();
