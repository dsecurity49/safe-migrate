SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE order_items ADD CONSTRAINT chk_items_qty_safe CHECK (qty > 0) NOT VALID;
