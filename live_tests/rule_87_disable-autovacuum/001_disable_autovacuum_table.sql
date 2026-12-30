-- expect: disable-autovacuum
-- forbid: destructive-object-drop chain-conflict
ALTER TABLE public.test_table SET (autovacuum_enabled = false);
