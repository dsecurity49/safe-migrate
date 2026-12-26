-- expect: require-explicit-index-name
-- forbid: chain-conflict
CREATE INDEX CONCURRENTLY ON public.test_table (name);
