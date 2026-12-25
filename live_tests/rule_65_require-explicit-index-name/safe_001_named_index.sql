-- forbid: require-explicit-index-name chain-conflict
CREATE INDEX CONCURRENTLY idx_test_table_named ON public.test_table (name);
