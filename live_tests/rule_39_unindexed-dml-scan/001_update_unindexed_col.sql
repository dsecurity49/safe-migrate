-- expect: unindexed-dml-scan
-- forbid: chain-conflict
UPDATE public.test_table SET status = 'done' WHERE category = 'cat_1';
