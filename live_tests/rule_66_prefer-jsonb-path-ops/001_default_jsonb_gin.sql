-- expect: prefer-jsonb-path-ops
-- forbid: chain-conflict
CREATE TABLE public.json_docs (id integer PRIMARY KEY, payload jsonb);
CREATE INDEX idx_json_docs_payload ON public.json_docs USING gin (payload);
