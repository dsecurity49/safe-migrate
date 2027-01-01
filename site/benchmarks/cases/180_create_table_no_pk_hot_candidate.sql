CREATE TABLE webhook_deliveries (payload jsonb NOT NULL, sent_at timestamptz NOT NULL DEFAULT now());
