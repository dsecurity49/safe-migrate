-- Safe: format with %I identifier quoting
DO $$ DECLARE t text := 'pg_class'; BEGIN EXECUTE format('SELECT count(*) FROM %I', t); END $$;
