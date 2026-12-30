-- forbid: volatile-check-constraint chain-conflict
CREATE TABLE public.positive_amounts (
    id integer PRIMARY KEY,
    amount integer CHECK (amount > 0)
);
