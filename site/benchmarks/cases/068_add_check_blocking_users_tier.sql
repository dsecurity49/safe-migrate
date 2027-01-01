ALTER TABLE users ADD CONSTRAINT chk_users_tier_range CHECK (tier BETWEEN 1 AND 10);
