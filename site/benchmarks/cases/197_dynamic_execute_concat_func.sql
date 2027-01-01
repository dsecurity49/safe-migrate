CREATE FUNCTION purge_table(tbl text) RETURNS void LANGUAGE plpgsql AS $$ BEGIN EXECUTE 'DELETE FROM ' || tbl; END; $$;
