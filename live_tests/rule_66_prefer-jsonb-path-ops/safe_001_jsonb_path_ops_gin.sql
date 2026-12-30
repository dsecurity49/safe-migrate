-- forbid: prefer-jsonb-path-ops chain-conflict
CREATE TABLE public.json_docs_safe (id integer PRIMARY KEY, payload jsonb);
CREATE INDEX idx_json_docs_safe_payload ON public.json_docs_safe USING gin (payload jsonb_path_ops);
