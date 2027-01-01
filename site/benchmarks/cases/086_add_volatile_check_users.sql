ALTER TABLE users ADD CONSTRAINT chk_users_rand CHECK (tier > random()) NOT VALID;
