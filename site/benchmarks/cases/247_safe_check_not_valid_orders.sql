SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE orders ADD CONSTRAINT chk_orders_total_safe CHECK (total_cents >= 0) NOT VALID;
