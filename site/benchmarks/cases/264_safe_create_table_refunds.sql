SET lock_timeout = '2s';
SET statement_timeout = '30s';
CREATE TABLE IF NOT EXISTS refunds (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, payment_id bigint NOT NULL, amount_cents bigint NOT NULL, reason text, created_at timestamptz NOT NULL DEFAULT now()
);
