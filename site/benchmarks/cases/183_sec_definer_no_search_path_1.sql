CREATE FUNCTION get_user_email(p_id bigint) RETURNS text LANGUAGE sql SECURITY DEFINER AS $$ SELECT email FROM users WHERE id = p_id; $$;
