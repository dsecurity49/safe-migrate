-- forbid: unreplicated-sequence-warning chain-conflict
ALTER TABLE public.child_table ADD COLUMN seq_col SERIAL;
