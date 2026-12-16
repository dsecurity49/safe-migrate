-- expect: unbounded-dml
-- forbid: chain-conflict
UPDATE public.test_table SET status = 'archived';
