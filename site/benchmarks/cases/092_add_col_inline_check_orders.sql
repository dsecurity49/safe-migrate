ALTER TABLE orders ADD COLUMN tax_cents int CHECK (tax_cents >= 0);
