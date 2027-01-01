SET lock_timeout = '2s';
ALTER TABLE orders ADD COLUMN extra_a text, VALIDATE CONSTRAINT orders_user_id_fkey;
