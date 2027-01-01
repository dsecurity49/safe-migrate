SET lock_timeout = '2s';
SET statement_timeout = '30s';
CREATE TABLE IF NOT EXISTS saved_searches (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, user_id bigint NOT NULL, query_text text NOT NULL, filters jsonb NOT NULL DEFAULT '{}'::jsonb
);
