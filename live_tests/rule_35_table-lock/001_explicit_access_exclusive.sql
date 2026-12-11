-- expect: table-lock
-- forbid: chain-conflict
LOCK TABLE public.test_table IN ACCESS EXCLUSIVE MODE;
