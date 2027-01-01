ALTER TABLE order_items ADD CONSTRAINT chk_items_qty_pos CHECK (qty > 0);
