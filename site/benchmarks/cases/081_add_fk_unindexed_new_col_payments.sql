SET lock_timeout = '2s';
ALTER TABLE payments ADD COLUMN reviewer_id bigint;
ALTER TABLE payments ADD CONSTRAINT fk_payments_reviewer FOREIGN KEY (reviewer_id) REFERENCES users (id) NOT VALID;
