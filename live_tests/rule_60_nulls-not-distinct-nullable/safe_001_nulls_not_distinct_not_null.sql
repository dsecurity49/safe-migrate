-- forbid: nulls-not-distinct-nullable chain-conflict
CREATE UNIQUE INDEX CONCURRENTLY idx_test_id_nnd ON public.test_table (id) NULLS NOT DISTINCT;
