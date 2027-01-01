SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS request_id text;
