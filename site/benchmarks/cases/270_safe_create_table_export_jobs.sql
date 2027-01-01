SET lock_timeout = '2s';
SET statement_timeout = '30s';
CREATE TABLE IF NOT EXISTS export_jobs (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, org_id bigint NOT NULL, status text NOT NULL DEFAULT 'queued', requested_at timestamptz NOT NULL DEFAULT now()
);
