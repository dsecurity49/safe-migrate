BEGIN;
ALTER TABLE orders ADD COLUMN channel text;
CREATE INDEX idx_orders_channel ON orders (channel);
COMMIT;
