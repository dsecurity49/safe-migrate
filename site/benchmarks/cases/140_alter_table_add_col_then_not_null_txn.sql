BEGIN;
ALTER TABLE orders ADD COLUMN tier_code text;
UPDATE orders SET tier_code = 'std';
ALTER TABLE orders ALTER COLUMN tier_code SET NOT NULL;
COMMIT;
