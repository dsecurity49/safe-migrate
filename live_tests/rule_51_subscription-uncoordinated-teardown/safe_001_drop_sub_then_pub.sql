-- forbid: subscription-uncoordinated-teardown chain-conflict
DROP SUBSCRIPTION IF EXISTS mysub;
DROP PUBLICATION mypub;
