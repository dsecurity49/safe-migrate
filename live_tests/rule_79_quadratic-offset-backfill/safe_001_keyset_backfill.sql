-- forbid: quadratic-offset-backfill chain-conflict
UPDATE public.test_table SET id = id WHERE id > 500 AND id <= 600;
