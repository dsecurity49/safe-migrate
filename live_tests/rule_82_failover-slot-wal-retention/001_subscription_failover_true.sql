-- pg-min: 17
-- expect: failover-slot-wal-retention
CREATE SUBSCRIPTION sub_failover CONNECTION 'host=pub dbname=app' PUBLICATION pub_app WITH (connect = false, failover = true);
