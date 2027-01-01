SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE audit_logs ADD CONSTRAINT fk_audit_actor_safe FOREIGN KEY (actor_id) REFERENCES users (id) NOT VALID;
