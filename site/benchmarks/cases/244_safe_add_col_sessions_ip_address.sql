SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS ip_address text;
