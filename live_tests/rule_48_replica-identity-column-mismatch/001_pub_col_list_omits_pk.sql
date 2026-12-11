-- pg-min: 15
-- expect: replica-identity-column-mismatch
-- forbid: chain-conflict
ALTER PUBLICATION mypub_filter SET TABLE public.filtered_orders (note);
