SET lock_timeout = '2s';
SET statement_timeout = '5min';
CREATE INDEX CONCURRENTLY idx_users_meta_path_ops ON users USING gin (metadata jsonb_path_ops);
