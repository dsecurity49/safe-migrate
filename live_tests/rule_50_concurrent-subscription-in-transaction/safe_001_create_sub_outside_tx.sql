-- forbid: concurrent-subscription-in-transaction chain-conflict
CREATE SUBSCRIPTION sm_tmp_sub CONNECTION 'host=127.0.0.1' PUBLICATION mypub WITH (connect = false);
