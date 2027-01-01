SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE orders SET (autovacuum_vacuum_scale_factor = 0.02);
