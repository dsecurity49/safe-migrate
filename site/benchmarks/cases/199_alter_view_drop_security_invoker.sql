CREATE VIEW tenant_secrets_summary AS SELECT org_id, count(*) AS cnt FROM tenant_secrets GROUP BY org_id;
