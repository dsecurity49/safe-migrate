CREATE OR REPLACE FUNCTION calc_net_cents(gross bigint, discount bigint) RETURNS bigint LANGUAGE sql IMMUTABLE AS $$ SELECT GREATEST(gross - discount, 0); $$;
