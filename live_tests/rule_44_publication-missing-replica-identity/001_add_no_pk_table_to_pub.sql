-- expect: publication-missing-replica-identity
-- forbid: chain-conflict
ALTER PUBLICATION mypub ADD TABLE public.no_pk_table;
