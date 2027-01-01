SET lock_timeout = '2s';
SET statement_timeout = '5min';
REFRESH MATERIALIZED VIEW CONCURRENTLY order_summary_mv;
