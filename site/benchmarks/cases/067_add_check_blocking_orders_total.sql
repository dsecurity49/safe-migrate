ALTER TABLE orders ADD CONSTRAINT chk_orders_total_pos CHECK (total_cents >= 0);
