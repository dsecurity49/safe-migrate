SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE order_items ADD COLUMN net_cents integer GENERATED ALWAYS AS (qty * unit_price_cents - discount_cents) VIRTUAL;
