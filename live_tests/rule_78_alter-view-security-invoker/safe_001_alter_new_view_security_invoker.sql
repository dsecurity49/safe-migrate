-- pg-min: 15
-- forbid: alter-view-security-invoker chain-conflict
CREATE VIEW public.fresh_view AS SELECT id FROM public.test_table;
ALTER VIEW public.fresh_view SET (security_invoker = true);
