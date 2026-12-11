-- forbid: unbounded-replica-identity-full chain-conflict
ALTER TABLE public.child_table REPLICA IDENTITY FULL;
