-- pg-version: 17
-- forbid: fk-restrict-sqlstate-change chain-conflict
CREATE TABLE public.restrict_child_17 (
    id integer PRIMARY KEY,
    parent_id integer UNIQUE REFERENCES public.test_table (id) ON DELETE RESTRICT
);
