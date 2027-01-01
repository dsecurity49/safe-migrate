SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE payments ADD COLUMN amount_dollars numeric GENERATED ALWAYS AS (amount_cents / 100.0) VIRTUAL;
