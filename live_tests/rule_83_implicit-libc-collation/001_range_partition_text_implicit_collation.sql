-- Opt-in rule: implicit-libc-collation
CREATE TABLE public.tenant_logs (region text, id bigint) PARTITION BY RANGE (region);
