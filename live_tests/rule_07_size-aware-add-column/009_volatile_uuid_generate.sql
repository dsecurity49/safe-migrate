CREATE FUNCTION sm_volatile_uuid() RETURNS uuid LANGUAGE sql VOLATILE AS $$ SELECT gen_random_uuid() $$;
ALTER TABLE test_table ADD COLUMN c UUID DEFAULT sm_volatile_uuid();
