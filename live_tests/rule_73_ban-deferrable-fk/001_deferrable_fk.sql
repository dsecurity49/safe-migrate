-- expect: ban-deferrable-fk
-- forbid: chain-conflict
CREATE TABLE public.fk_defer (
    id integer PRIMARY KEY,
    parent_id integer UNIQUE REFERENCES public.test_table (id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
);
