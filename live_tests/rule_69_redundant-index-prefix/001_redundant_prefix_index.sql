-- expect: redundant-index-prefix
-- forbid: chain-conflict
CREATE TABLE public.prefix_tbl (id integer PRIMARY KEY, a integer, b integer);
CREATE INDEX idx_prefix_ab ON public.prefix_tbl (a, b);
CREATE INDEX idx_prefix_a ON public.prefix_tbl (a);
