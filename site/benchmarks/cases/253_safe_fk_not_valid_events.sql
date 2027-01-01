SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE events ADD CONSTRAINT fk_events_user_safe FOREIGN KEY (user_id) REFERENCES users (id) NOT VALID;
