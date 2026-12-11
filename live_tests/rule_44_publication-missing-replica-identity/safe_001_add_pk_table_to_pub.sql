-- forbid: publication-missing-replica-identity chain-conflict
ALTER PUBLICATION mypub ADD TABLE public.child_table;
