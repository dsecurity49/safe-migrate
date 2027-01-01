SET lock_timeout = '2s';
SET statement_timeout = '5min';
CREATE INDEX CONCURRENTLY idx_audit_logs_actor_safe ON audit_logs (actor_id);
