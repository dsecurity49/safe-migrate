-- forbid: ban-set-default chain-conflict
CREATE TABLE public.fresh_default_tbl (id integer);
ALTER TABLE public.fresh_default_tbl ALTER COLUMN id SET DEFAULT 1;
