ALTER TABLE order_items ADD CONSTRAINT uq_items_order_sku UNIQUE (order_id, sku);
