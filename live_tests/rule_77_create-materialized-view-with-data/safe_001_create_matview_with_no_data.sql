-- forbid: create-materialized-view-with-data chain-conflict
CREATE MATERIALIZED VIEW public.mv_test_nodata AS SELECT id FROM public.test_table WITH NO DATA;
