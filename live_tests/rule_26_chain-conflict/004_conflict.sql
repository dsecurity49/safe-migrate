-- forbid: chain-conflict
ALTER TABLE test_table ADD COLUMN c INT;
ALTER TABLE test_table DROP COLUMN c;
