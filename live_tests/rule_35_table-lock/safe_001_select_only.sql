-- forbid: table-lock chain-conflict
SELECT id FROM public.test_table LIMIT 1;
