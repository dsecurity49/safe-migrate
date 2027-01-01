ALTER TABLE audit_logs ADD CONSTRAINT pk_audit_logs_actor PRIMARY KEY (actor_id, logged_at);
