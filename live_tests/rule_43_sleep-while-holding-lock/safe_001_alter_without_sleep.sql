-- forbid: sleep-while-holding-lock chain-conflict
BEGIN;
ALTER TABLE public.test_table ADD COLUMN nosleep_col text;
COMMIT;
