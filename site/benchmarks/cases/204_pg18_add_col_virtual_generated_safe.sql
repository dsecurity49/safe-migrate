SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE orders ADD COLUMN total_dollars numeric GENERATED ALWAYS AS (total_cents / 100.0) VIRTUAL;
