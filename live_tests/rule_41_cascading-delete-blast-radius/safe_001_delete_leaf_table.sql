-- forbid: cascading-delete-blast-radius chain-conflict
DELETE FROM public.cascade_child WHERE id = 1001;
