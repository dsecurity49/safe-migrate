-- forbid: btree-index-row-size chain-conflict
CREATE INDEX CONCURRENTLY idx_test_table_id_btree ON public.test_table (id);
