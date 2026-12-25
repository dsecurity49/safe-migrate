-- forbid: ban-deferrable-fk chain-conflict
CREATE TABLE public.fk_immediate (
    id integer PRIMARY KEY,
    parent_id integer UNIQUE REFERENCES public.test_table (id) ON DELETE CASCADE
);
