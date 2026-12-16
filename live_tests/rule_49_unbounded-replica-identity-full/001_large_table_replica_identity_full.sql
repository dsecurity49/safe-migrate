-- expect: unbounded-replica-identity-full
-- forbid: chain-conflict
ALTER TABLE public.test_table REPLICA IDENTITY FULL;
