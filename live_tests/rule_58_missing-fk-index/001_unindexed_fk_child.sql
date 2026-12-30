-- expect: missing-fk-index
-- forbid: chain-conflict
CREATE TABLE public.audit_items (
    id integer PRIMARY KEY,
    parent_id integer REFERENCES public.test_table (id)
);
