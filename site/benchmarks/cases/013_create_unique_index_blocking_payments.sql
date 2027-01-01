CREATE UNIQUE INDEX idx_payments_order_provider_uniq ON payments (order_id, provider);
