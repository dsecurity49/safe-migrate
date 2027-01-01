BEGIN;
ALTER TYPE order_status_enum ADD VALUE 'refunded';
UPDATE orders SET status = 'refunded'::order_status_enum::text WHERE id = 1;
COMMIT;
