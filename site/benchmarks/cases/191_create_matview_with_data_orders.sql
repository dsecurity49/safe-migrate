CREATE MATERIALIZED VIEW user_order_totals_mv AS SELECT user_id, count(*) AS cnt FROM orders GROUP BY user_id WITH DATA;
