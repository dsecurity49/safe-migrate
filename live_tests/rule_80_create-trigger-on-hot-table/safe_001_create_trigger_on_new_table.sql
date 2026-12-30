-- forbid: create-trigger-on-hot-table chain-conflict
CREATE TABLE public.fresh_trg_tbl (id integer);
CREATE FUNCTION public.trg_audit_safe_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;
CREATE TRIGGER trg_fresh_audit AFTER INSERT ON public.fresh_trg_tbl FOR EACH ROW EXECUTE FUNCTION public.trg_audit_safe_fn();
