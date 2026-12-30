-- forbid: disable-autovacuum chain-conflict
ALTER TABLE public.test_table SET (autovacuum_vacuum_scale_factor = 0.05);
