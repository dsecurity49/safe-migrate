CREATE FUNCTION mark_order_paid(p_id bigint) RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN UPDATE orders SET status = 'paid' WHERE id = p_id; END; $$;
