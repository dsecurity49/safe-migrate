-- expect: dml-after-access-exclusive-lock
-- forbid: chain-conflict
BEGIN;
ALTER TABLE public.test_table ADD COLUMN tmp_flag boolean;
UPDATE public.test_table SET tmp_flag = true WHERE id = 1001;
COMMIT;
