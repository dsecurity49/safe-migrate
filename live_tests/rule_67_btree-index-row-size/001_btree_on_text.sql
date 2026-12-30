-- expect: btree-index-row-size
-- forbid: chain-conflict
CREATE TABLE public.articles (id integer PRIMARY KEY, body text);
CREATE INDEX idx_articles_body ON public.articles (body);
