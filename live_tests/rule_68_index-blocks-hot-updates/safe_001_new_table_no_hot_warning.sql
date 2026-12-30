-- forbid: index-blocks-hot-updates chain-conflict
CREATE TABLE public.fresh_tbl (id integer PRIMARY KEY, val integer);
CREATE INDEX idx_fresh_tbl_val ON public.fresh_tbl (val);
