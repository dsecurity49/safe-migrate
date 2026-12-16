-- forbid: dml-after-access-exclusive-lock chain-conflict
UPDATE public.test_table SET status = 'ok' WHERE id = 1001;
