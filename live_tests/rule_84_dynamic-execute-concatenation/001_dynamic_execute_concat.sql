-- Opt-in rule: dynamic-execute-concatenation
DO $$ DECLARE t text := 'users'; BEGIN EXECUTE 'SELECT count(*) FROM ' || t; END $$;
