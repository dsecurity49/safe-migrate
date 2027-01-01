CREATE POLICY tenant_secrets_ro ON tenant_secrets FOR SELECT TO app_readonly USING (org_id = current_setting('app.org_id', true)::bigint);
