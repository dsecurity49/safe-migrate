-- forbid: require-explicit-fk-on-delete chain-conflict
CREATE TABLE public.fk_explicit (
    id integer PRIMARY KEY,
    parent_id integer UNIQUE REFERENCES public.test_table (id) ON DELETE CASCADE
);
