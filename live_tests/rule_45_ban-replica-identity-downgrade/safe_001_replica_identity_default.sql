-- forbid: ban-replica-identity-downgrade chain-conflict
ALTER TABLE public.test_table REPLICA IDENTITY DEFAULT;
