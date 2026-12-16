-- expect: concurrent-subscription-in-transaction
-- forbid: chain-conflict
BEGIN;
CREATE SUBSCRIPTION sm_tmp_sub CONNECTION 'host=127.0.0.1' PUBLICATION mypub;
COMMIT;
