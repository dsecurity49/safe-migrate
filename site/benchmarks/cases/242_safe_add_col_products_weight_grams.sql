SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE products ADD COLUMN IF NOT EXISTS weight_grams integer NOT NULL DEFAULT 0;
