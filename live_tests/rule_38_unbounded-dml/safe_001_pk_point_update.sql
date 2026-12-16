-- forbid: unbounded-dml chain-conflict
UPDATE public.test_table SET status = 'archived' WHERE id = 1001;
