SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE payments ADD COLUMN IF NOT EXISTS fee_cents bigint NOT NULL DEFAULT 0;
