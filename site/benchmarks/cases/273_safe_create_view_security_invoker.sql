CREATE OR REPLACE VIEW recent_orders_view WITH (security_invoker = true) AS SELECT id, user_id, status, total_cents FROM orders WHERE status = 'paid';
