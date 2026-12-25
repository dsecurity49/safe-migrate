-- expect: nulls-not-distinct-nullable
-- forbid: chain-conflict
CREATE UNIQUE INDEX CONCURRENTLY idx_test_name_nnd ON public.test_table (name) NULLS NOT DISTINCT;
