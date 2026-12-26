-- forbid: invalid-index-if-not-exists chain-conflict
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_test_table_new_safe ON public.test_table (name);
