SET lock_timeout = '2s';
SET statement_timeout = '30s';
CREATE INDEX idx_events_user_only ON ONLY events (user_id);
