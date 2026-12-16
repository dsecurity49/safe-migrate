-- expect: unindexed-fk-cascade-scan
-- forbid: chain-conflict
DELETE FROM public.test_table WHERE id = 1001;
