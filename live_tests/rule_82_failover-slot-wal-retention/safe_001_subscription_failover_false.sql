-- pg-min: 17
-- Safe: failover disabled
CREATE SUBSCRIPTION sub_regular CONNECTION 'host=pub dbname=app' PUBLICATION pub_app WITH (connect = false, failover = false);
