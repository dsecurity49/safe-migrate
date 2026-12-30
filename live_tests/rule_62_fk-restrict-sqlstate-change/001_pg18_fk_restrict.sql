-- pg-version: 18
-- expect: fk-restrict-sqlstate-change
-- forbid: chain-conflict
CREATE TABLE public.restrict_child (
    id integer PRIMARY KEY,
    parent_id integer UNIQUE REFERENCES public.test_table (id) ON DELETE RESTRICT
);
