SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE payments ADD CONSTRAINT chk_payments_amt_safe CHECK (amount_cents >= 0) NOT VALID;
