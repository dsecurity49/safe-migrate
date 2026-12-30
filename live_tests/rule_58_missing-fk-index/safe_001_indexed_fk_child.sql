-- forbid: missing-fk-index chain-conflict
CREATE TABLE public.audit_items_indexed (
    id integer PRIMARY KEY,
    parent_id integer UNIQUE REFERENCES public.test_table (id)
);
