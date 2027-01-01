SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE users ADD CONSTRAINT chk_users_tier_safe CHECK (tier > 0) NOT VALID;
