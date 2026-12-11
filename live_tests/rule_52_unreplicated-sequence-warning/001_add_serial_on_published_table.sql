-- expect: unreplicated-sequence-warning
-- forbid: chain-conflict
ALTER TABLE public.test_table ADD COLUMN seq_col SERIAL;
