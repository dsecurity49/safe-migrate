SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE products ADD CONSTRAINT chk_products_price_safe CHECK (price >= 0) NOT VALID;
