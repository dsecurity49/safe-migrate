-- forbid: pgvector-hnsw-params chain-conflict
CREATE TABLE public.embeddings_ok (id integer PRIMARY KEY, vec text);
CREATE INDEX idx_embeddings_ok_vec ON public.embeddings_ok USING hnsw (vec vector_l2_ops) WITH (m = 16, ef_construction = 64);
