BEGIN;
DROP INDEX idx_payments_provider;
CREATE INDEX idx_payments_provider ON payments (provider, status);
COMMIT;
