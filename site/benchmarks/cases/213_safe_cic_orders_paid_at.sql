SET lock_timeout = '2s';
SET statement_timeout = '5min';
CREATE INDEX CONCURRENTLY idx_orders_paid_at_safe ON orders (paid_at);
