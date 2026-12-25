-- forbid: compound-alter-mixed-locks chain-conflict
SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE public.test_table
    ADD COLUMN extra_flag_a boolean,
    ADD COLUMN extra_flag_b boolean;
