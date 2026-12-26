-- Opt-in rule: dynamic-execute-concatenation
DO $$ DECLARE t text := 'pg_class'; BEGIN EXECUTE 'SELECT count(*) FROM ' || t; END $$;
