-- expect: index-blocks-hot-updates
-- forbid: chain-conflict
CREATE INDEX CONCURRENTLY idx_test_table_hot ON public.test_table (status);
