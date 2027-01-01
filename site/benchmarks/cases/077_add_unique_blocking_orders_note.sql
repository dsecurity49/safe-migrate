ALTER TABLE orders ADD CONSTRAINT uq_orders_user_note UNIQUE (user_id, note);
