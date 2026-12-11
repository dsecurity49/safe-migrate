-- expect: cascading-delete-blast-radius
-- forbid: chain-conflict
DELETE FROM public.test_table WHERE id = 1001;
