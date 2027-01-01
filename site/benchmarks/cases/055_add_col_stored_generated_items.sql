ALTER TABLE order_items ADD COLUMN line_total bigint GENERATED ALWAYS AS (qty * unit_price_cents) STORED;
