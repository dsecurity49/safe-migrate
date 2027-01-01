SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE users ADD CONSTRAINT nn_users_bio NOT NULL bio NOT VALID;
