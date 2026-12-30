-- forbid: require-idle-in-transaction-timeout chain-conflict
SET idle_in_transaction_session_timeout = '30s';
SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE public.test_table ADD COLUMN idle_check text;
