CREATE UNIQUE INDEX idx_orders_user_created_uniq ON orders (user_id, created_at);
