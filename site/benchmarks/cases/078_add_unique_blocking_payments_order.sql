ALTER TABLE payments ADD CONSTRAINT uq_payments_order_provider UNIQUE (order_id, provider);
