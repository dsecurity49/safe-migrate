SET lock_timeout = '2s';
SET statement_timeout = '30s';
CREATE MATERIALIZED VIEW IF NOT EXISTS daily_revenue_mv AS SELECT region, sum(total_cents) AS rev FROM orders GROUP BY region WITH NO DATA;
