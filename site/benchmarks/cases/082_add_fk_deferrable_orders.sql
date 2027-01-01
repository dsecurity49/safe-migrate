SET lock_timeout = '2s';
ALTER TABLE orders ADD COLUMN approver_id bigint;
ALTER TABLE orders ADD CONSTRAINT fk_orders_approver FOREIGN KEY (approver_id) REFERENCES users (id) DEFERRABLE INITIALLY DEFERRED NOT VALID;
