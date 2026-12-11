-- expect: ban-replica-identity-downgrade
-- forbid: chain-conflict
ALTER TABLE public.test_table REPLICA IDENTITY NOTHING;
