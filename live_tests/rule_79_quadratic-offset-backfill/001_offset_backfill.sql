-- expect: quadratic-offset-backfill
-- forbid: chain-conflict
UPDATE public.test_table SET id = id WHERE id IN (SELECT id FROM public.test_table ORDER BY id LIMIT 100 OFFSET 500);
