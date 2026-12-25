-- expect: drop-generated-expression
-- forbid: chain-conflict
CREATE TABLE public.calc_items (
    id integer PRIMARY KEY,
    base integer NOT NULL,
    doubled integer GENERATED ALWAYS AS (base * 2) STORED
);
ALTER TABLE public.calc_items ALTER COLUMN doubled DROP EXPRESSION;
