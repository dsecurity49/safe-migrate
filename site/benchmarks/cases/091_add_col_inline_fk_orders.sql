ALTER TABLE orders ADD COLUMN org_id bigint REFERENCES organizations (id);
