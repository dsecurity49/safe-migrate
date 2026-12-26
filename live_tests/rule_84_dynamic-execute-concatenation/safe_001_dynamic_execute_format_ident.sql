-- Safe: format with %I identifier quoting
DO $$ DECLARE t text := 'users'; BEGIN EXECUTE format('SELECT count(*) FROM %I', t); END $$;
