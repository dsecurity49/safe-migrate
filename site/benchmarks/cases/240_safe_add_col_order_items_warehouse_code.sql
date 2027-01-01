SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE order_items ADD COLUMN IF NOT EXISTS warehouse_code text NOT NULL DEFAULT 'main';
