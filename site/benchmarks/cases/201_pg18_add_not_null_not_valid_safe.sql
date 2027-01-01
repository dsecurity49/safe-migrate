SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE orders ADD CONSTRAINT nn_orders_note NOT NULL note NOT VALID;
