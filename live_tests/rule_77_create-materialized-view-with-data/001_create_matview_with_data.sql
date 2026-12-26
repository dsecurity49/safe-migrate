-- expect: create-materialized-view-with-data
-- forbid: chain-conflict
CREATE MATERIALIZED VIEW public.mv_test_data AS SELECT id FROM public.test_table;
