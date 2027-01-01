SET lock_timeout = '2s';
SET statement_timeout = '5min';
REINDEX INDEX CONCURRENTLY idx_users_org_id;
