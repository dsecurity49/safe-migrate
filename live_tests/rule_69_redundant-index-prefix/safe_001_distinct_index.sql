-- forbid: redundant-index-prefix chain-conflict
CREATE TABLE public.distinct_tbl (id integer PRIMARY KEY, a integer, b integer);
CREATE INDEX idx_distinct_a ON public.distinct_tbl (a);
CREATE INDEX idx_distinct_b ON public.distinct_tbl (b);
