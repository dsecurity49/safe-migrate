SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS billing_email text;
