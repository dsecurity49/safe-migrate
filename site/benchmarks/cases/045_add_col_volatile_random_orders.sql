ALTER TABLE orders ADD COLUMN rand_score double precision NOT NULL DEFAULT random();
