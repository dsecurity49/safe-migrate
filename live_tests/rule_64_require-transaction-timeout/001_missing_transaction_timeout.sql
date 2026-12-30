-- pg-version: 18
-- expect: require-transaction-timeout
-- forbid: chain-conflict
SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE public.test_table ADD COLUMN tx_check text;
