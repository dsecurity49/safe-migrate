-- expect: pgvector-hnsw-params
-- forbid: chain-conflict
CREATE TABLE public.embeddings (id integer PRIMARY KEY, vec text);
CREATE INDEX idx_embeddings_vec ON public.embeddings USING hnsw (vec vector_l2_ops);
