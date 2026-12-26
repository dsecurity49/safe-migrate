-- expect: require-explicit-fk-on-delete
-- forbid: chain-conflict
CREATE TABLE public.fk_implicit (
    id integer PRIMARY KEY,
    parent_id integer UNIQUE REFERENCES public.test_table (id)
);
