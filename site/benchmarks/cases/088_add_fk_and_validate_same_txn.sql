BEGIN;
SET LOCAL lock_timeout = '2s';
ALTER TABLE audit_logs ADD CONSTRAINT fk_audit_u FOREIGN KEY (actor_id) REFERENCES users (id) NOT VALID;
ALTER TABLE audit_logs VALIDATE CONSTRAINT fk_audit_u;
COMMIT;
