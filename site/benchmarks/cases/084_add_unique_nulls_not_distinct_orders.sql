SET lock_timeout = '2s';
ALTER TABLE orders ADD CONSTRAINT uq_orders_note_nnd UNIQUE NULLS NOT DISTINCT (note);
