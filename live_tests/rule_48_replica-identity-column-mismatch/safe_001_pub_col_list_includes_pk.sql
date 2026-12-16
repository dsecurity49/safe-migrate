-- pg-min: 15
-- forbid: replica-identity-column-mismatch chain-conflict
ALTER PUBLICATION mypub_filter SET TABLE public.filtered_orders (id, note);
