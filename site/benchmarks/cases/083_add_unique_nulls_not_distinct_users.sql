SET lock_timeout = '2s';
ALTER TABLE users ADD CONSTRAINT uq_users_ext_nnd UNIQUE NULLS NOT DISTINCT (external_id);
