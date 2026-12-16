DO $$ BEGIN -- commented DDL: ALTER TABLE test_table DROP COLUMN id;
RAISE NOTICE 'done'; END $$;
