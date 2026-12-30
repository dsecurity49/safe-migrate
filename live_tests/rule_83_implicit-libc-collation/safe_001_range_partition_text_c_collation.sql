-- Safe: explicit C collation on range partition key
CREATE TABLE public.tenant_logs_c (region text COLLATE "C", id bigint) PARTITION BY RANGE (region);
