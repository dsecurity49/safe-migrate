SET lock_timeout = '2s';
SET statement_timeout = '5min';
CREATE INDEX CONCURRENTLY idx_order_items_sku_safe ON order_items (sku);
