DO $$ BEGIN EXECUTE 'ALTER TABLE orders ADD COLUMN dyn_col text'; END $$;
