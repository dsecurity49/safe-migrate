-- pg-version: 18
-- forbid: require-transaction-timeout chain-conflict
SET transaction_timeout = '60s';
SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE public.test_table ADD COLUMN tx_check text;
