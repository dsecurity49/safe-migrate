-- pg-min: 15
-- expect: publication-row-filter-eviction
-- forbid: chain-conflict
ALTER TABLE public.filtered_orders DROP COLUMN id CASCADE;
