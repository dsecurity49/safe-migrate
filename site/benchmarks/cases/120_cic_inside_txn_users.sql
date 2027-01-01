BEGIN;
SET LOCAL lock_timeout = '2s';
CREATE INDEX CONCURRENTLY idx_users_tier_tx ON users (tier);
COMMIT;
