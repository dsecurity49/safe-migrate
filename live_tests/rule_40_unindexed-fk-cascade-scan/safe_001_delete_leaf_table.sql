-- forbid: unindexed-fk-cascade-scan chain-conflict
DELETE FROM public.cascade_child WHERE id = 1001;
