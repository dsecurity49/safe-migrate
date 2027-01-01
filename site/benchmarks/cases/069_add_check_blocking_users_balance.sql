ALTER TABLE users ADD CONSTRAINT chk_users_balance_nonneg CHECK (balance >= 0);
