ALTER TABLE payments ADD CONSTRAINT chk_payments_amt_pos CHECK (amount_cents > 0);
