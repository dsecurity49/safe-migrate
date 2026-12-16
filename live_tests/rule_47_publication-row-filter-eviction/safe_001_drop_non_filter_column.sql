-- pg-min: 15
-- forbid: publication-row-filter-eviction chain-conflict
ALTER TABLE public.filtered_orders DROP COLUMN extra;
