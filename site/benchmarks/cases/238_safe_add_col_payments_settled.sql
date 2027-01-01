SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE payments ADD COLUMN IF NOT EXISTS settled boolean NOT NULL DEFAULT false;
