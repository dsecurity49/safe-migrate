ALTER TABLE orders ADD CONSTRAINT fk_orders_user_check FOREIGN KEY (user_id) REFERENCES users (id);
