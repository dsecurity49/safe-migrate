SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE order_items ADD COLUMN IF NOT EXISTS tax_rate_bps integer NOT NULL DEFAULT 0;
