DO $$ BEGIN EXECUTE format('SELECT * FROM %I', 'test_table'); END $$;
