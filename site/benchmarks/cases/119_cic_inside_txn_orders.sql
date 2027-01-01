BEGIN;
CREATE INDEX CONCURRENTLY idx_orders_region_tx ON orders (region);
COMMIT;
