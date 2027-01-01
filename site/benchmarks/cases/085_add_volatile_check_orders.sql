ALTER TABLE orders ADD CONSTRAINT chk_orders_past CHECK (created_at <= now()) NOT VALID;
