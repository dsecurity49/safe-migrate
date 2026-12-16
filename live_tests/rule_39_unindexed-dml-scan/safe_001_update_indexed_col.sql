-- forbid: unindexed-dml-scan chain-conflict
UPDATE public.test_table SET status = 'done' WHERE note = 'note_1001';
