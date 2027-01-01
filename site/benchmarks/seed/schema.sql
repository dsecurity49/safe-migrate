-- Shared benchmark database schema and deterministic seed data.
-- Designed to run identically on PostgreSQL 15, 18, and 19 so every tool
-- is evaluated against the exact same tables, indexes, constraints, views,
-- routines, triggers, publications, RLS policies, and realistic row counts.

SET client_min_messages = warning;

-- Roles (idempotent creation)
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_readonly') THEN
    CREATE ROLE app_readonly;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_writer') THEN
    CREATE ROLE app_writer;
  END IF;
END
$$;

-- Custom enum and sequence
CREATE TYPE order_status_enum AS ENUM ('pending', 'paid', 'shipped', 'cancelled');
CREATE SEQUENCE invoice_seq START 1000;

-- Organizations (small lookup table: 2,000 rows)
CREATE TABLE organizations (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name text NOT NULL,
  slug text NOT NULL UNIQUE,
  plan text NOT NULL DEFAULT 'free',
  created_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO organizations (name, slug, plan)
SELECT
  'Org ' || g,
  'org-' || g,
  CASE WHEN g % 10 = 0 THEN 'enterprise' WHEN g % 3 = 0 THEN 'pro' ELSE 'free' END
FROM generate_series(1, 2000) AS g;

-- Users (hot table: 110,000 rows)
CREATE TABLE users (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id bigint NOT NULL REFERENCES organizations(id),
  email text NOT NULL UNIQUE,
  username text NOT NULL,
  status text NOT NULL DEFAULT 'active',
  external_id text,
  bio text,
  tier integer NOT NULL DEFAULT 1,
  balance numeric(12, 2) NOT NULL DEFAULT 0.00,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO users (org_id, email, username, status, external_id, bio, tier, balance, metadata)
SELECT
  ((g - 1) % 2000) + 1,
  'user' || g || '@example.com',
  'user_' || g,
  CASE WHEN g % 20 = 0 THEN 'suspended' ELSE 'active' END,
  CASE WHEN g % 5 = 0 THEN NULL ELSE 'ext_' || g END,
  'Bio for user ' || g,
  (g % 4) + 1,
  (g % 500)::numeric(12, 2),
  jsonb_build_object('role', CASE WHEN g % 50 = 0 THEN 'admin' ELSE 'member' END, 'region', CASE WHEN g % 2 = 0 THEN 'us' ELSE 'eu' END)
FROM generate_series(1, 110000) AS g;

CREATE INDEX idx_users_org_id ON users (org_id);
CREATE INDEX idx_users_status_created ON users (status, created_at);

-- Orders (hot table: 120,000 rows)
CREATE TABLE orders (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id bigint NOT NULL REFERENCES users(id),
  status text NOT NULL DEFAULT 'pending',
  total_cents bigint NOT NULL DEFAULT 0,
  region text NOT NULL DEFAULT 'us',
  shipping_region text NOT NULL DEFAULT 'us',
  currency varchar(3) NOT NULL DEFAULT 'USD',
  note text,
  created_at timestamptz NOT NULL DEFAULT now(),
  paid_at timestamptz
);

INSERT INTO orders (user_id, status, total_cents, region, shipping_region, currency, note, paid_at)
SELECT
  ((g - 1) % 110000) + 1,
  CASE WHEN g % 4 = 0 THEN 'paid' WHEN g % 4 = 1 THEN 'shipped' WHEN g % 4 = 2 THEN 'pending' ELSE 'cancelled' END,
  (g % 25000) + 100,
  CASE WHEN g % 2 = 0 THEN 'us' ELSE 'eu' END,
  CASE WHEN g % 3 = 0 THEN 'eu' ELSE 'us' END,
  CASE WHEN g % 3 = 0 THEN 'EUR' ELSE 'USD' END,
  CASE WHEN g % 10 = 0 THEN 'priority' ELSE NULL END,
  CASE WHEN g % 4 IN (0, 1) THEN now() - ((g % 365) || ' days')::interval ELSE NULL END
FROM generate_series(1, 120000) AS g;

CREATE INDEX idx_orders_user_id ON orders (user_id);
CREATE INDEX idx_orders_status_created ON orders (status, created_at);

-- Order items (hot table: 120,000 rows, cascading FK to orders)
CREATE TABLE order_items (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  order_id bigint NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  sku text NOT NULL,
  qty integer NOT NULL DEFAULT 1,
  unit_price_cents integer NOT NULL DEFAULT 500,
  discount_cents integer NOT NULL DEFAULT 0
);

INSERT INTO order_items (order_id, sku, qty, unit_price_cents, discount_cents)
SELECT
  ((g - 1) % 120000) + 1,
  'SKU-' || ((g % 5000) + 1),
  (g % 5) + 1,
  ((g % 200) + 1) * 100,
  CASE WHEN g % 10 = 0 THEN 50 ELSE 0 END
FROM generate_series(1, 120000) AS g;

CREATE INDEX idx_order_items_order_id ON order_items (order_id);

-- Payments (hot table: 110,000 rows; intentionally no FK index on order_id for FK-scan tests)
CREATE TABLE payments (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  order_id bigint NOT NULL REFERENCES orders(id),
  amount_cents bigint NOT NULL,
  provider text NOT NULL DEFAULT 'stripe',
  status text NOT NULL DEFAULT 'captured',
  processed_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO payments (order_id, amount_cents, provider, status)
SELECT
  ((g - 1) % 120000) + 1,
  (g % 25000) + 100,
  CASE WHEN g % 3 = 0 THEN 'adyen' ELSE 'stripe' END,
  CASE WHEN g % 25 = 0 THEN 'failed' ELSE 'captured' END
FROM generate_series(1, 110000) AS g;

CREATE INDEX idx_payments_provider ON payments (provider);
CREATE INDEX idx_payments_order_id ON payments (order_id);

-- Partitioned events table (hot: 120,000 rows across 2 partitions)
CREATE TABLE events (
  id bigint NOT NULL,
  user_id bigint NOT NULL,
  event_type text NOT NULL,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL,
  PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);

CREATE TABLE events_2025 PARTITION OF events
  FOR VALUES FROM ('2025-01-01 00:00:00+00') TO ('2026-01-01 00:00:00+00');

CREATE TABLE events_2026 PARTITION OF events
  FOR VALUES FROM ('2026-01-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');

INSERT INTO events (id, user_id, event_type, payload, created_at)
SELECT
  g,
  ((g - 1) % 110000) + 1,
  CASE WHEN g % 3 = 0 THEN 'checkout' WHEN g % 3 = 1 THEN 'view' ELSE 'click' END,
  jsonb_build_object('seq', g),
  timestamptz '2025-01-01 00:00:00+00' + ((g % 360) || ' days')::interval
FROM generate_series(1, 60000) AS g;

INSERT INTO events (id, user_id, event_type, payload, created_at)
SELECT
  g + 60000,
  ((g - 1) % 110000) + 1,
  CASE WHEN g % 3 = 0 THEN 'checkout' WHEN g % 3 = 1 THEN 'view' ELSE 'click' END,
  jsonb_build_object('seq', g),
  timestamptz '2026-01-01 00:00:00+00' + ((g % 360) || ' days')::interval
FROM generate_series(1, 60000) AS g;

-- Audit logs (hot table without primary key: 105,000 rows)
CREATE TABLE audit_logs (
  actor_id bigint NOT NULL,
  action text NOT NULL,
  target_table text NOT NULL,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  logged_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO audit_logs (actor_id, action, target_table)
SELECT
  ((g - 1) % 110000) + 1,
  CASE WHEN g % 2 = 0 THEN 'update' ELSE 'insert' END,
  CASE WHEN g % 3 = 0 THEN 'orders' ELSE 'users' END
FROM generate_series(1, 105000) AS g;

-- Sessions (medium table: 25,000 rows)
CREATE TABLE sessions (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id bigint NOT NULL REFERENCES users(id),
  token text NOT NULL UNIQUE,
  expires_at timestamptz NOT NULL DEFAULT now() + interval '7 days'
);

INSERT INTO sessions (user_id, token)
SELECT
  ((g - 1) % 110000) + 1,
  md5('tok-' || g)
FROM generate_series(1, 25000) AS g;

CREATE INDEX idx_sessions_user_id ON sessions (user_id);

-- Products (medium table: 15,000 rows)
CREATE TABLE products (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  sku text NOT NULL UNIQUE,
  name text NOT NULL,
  price numeric(10, 2) NOT NULL,
  tags jsonb NOT NULL DEFAULT '[]'::jsonb,
  active boolean NOT NULL DEFAULT true
);

INSERT INTO products (sku, name, price, tags, active)
SELECT
  'SKU-' || g,
  'Product ' || g,
  ((g % 500) + 1)::numeric(10, 2),
  jsonb_build_array('cat-' || (g % 10)),
  (g % 10 <> 0)
FROM generate_series(1, 15000) AS g;

-- Small tables (safe-size controls)
CREATE TABLE feature_flags (
  key text PRIMARY KEY,
  enabled boolean NOT NULL DEFAULT false,
  rollout_pct integer NOT NULL DEFAULT 0
);

INSERT INTO feature_flags (key, enabled, rollout_pct)
SELECT 'flag_' || g, (g % 2 = 0), (g * 5) % 100
FROM generate_series(1, 20) AS g;

CREATE TABLE temp_staging (
  id integer PRIMARY KEY,
  label text
);

INSERT INTO temp_staging (id, label)
SELECT g, 'stage_' || g FROM generate_series(1, 5) AS g;

-- RLS table
CREATE TABLE tenant_secrets (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id bigint NOT NULL REFERENCES organizations(id),
  secret_name text NOT NULL,
  ciphertext bytea NOT NULL
);
CREATE INDEX idx_tenant_secrets_org_id ON tenant_secrets (org_id);
ALTER TABLE tenant_secrets ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_secrets_isolation ON tenant_secrets
  FOR ALL USING (org_id = current_setting('app.org_id', true)::bigint);

-- Views and materialized views
CREATE VIEW active_users_view AS
SELECT id, email, username, org_id, tier
FROM users
WHERE status = 'active';

CREATE MATERIALIZED VIEW order_summary_mv AS
SELECT region, status, count(*) AS order_count, sum(total_cents) AS gross_cents
FROM orders
GROUP BY region, status;

CREATE UNIQUE INDEX idx_order_summary_mv_pk ON order_summary_mv (region, status);

-- Functions and triggers
CREATE FUNCTION compute_order_total(p_order_id bigint)
RETURNS bigint
LANGUAGE sql
STABLE
AS $$
  SELECT COALESCE(SUM(qty * unit_price_cents - discount_cents), 0)
  FROM order_items
  WHERE order_id = p_order_id;
$$;

CREATE FUNCTION touch_updated_at()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_users_updated_at
  BEFORE UPDATE ON users
  FOR EACH ROW
  EXECUTE FUNCTION touch_updated_at();

-- Logical replication publications (PG 15+ supports row filters)
CREATE PUBLICATION app_pub FOR TABLE orders, payments;
CREATE PUBLICATION filtered_pub FOR TABLE orders WHERE (region = 'us');

-- Refresh planner statistics so reltuples and relation sizes are accurate
VACUUM ANALYZE;
