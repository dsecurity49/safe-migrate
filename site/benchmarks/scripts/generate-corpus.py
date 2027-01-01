#!/usr/bin/env python3
"""
Deterministic generator for the 300-case PostgreSQL migration safety benchmark corpus.

Writes:
  - site/benchmarks/cases/<NNN>_<slug>.sql  (300 standalone SQL migration files)
  - site/benchmarks/cases/manifest.json     (ground-truth metadata for every case)

Every case targets objects defined in site/benchmarks/seed/schema.sql so static,
schema-cached, DB-aware, and live-execution linters are all evaluated on identical
real-world migrations across PostgreSQL 15, 18, and 19.
"""

from __future__ import annotations

import json
import pathlib
import shutil
from dataclasses import dataclass, asdict

ROOT = pathlib.Path(__file__).resolve().parent.parent
CASES_DIR = ROOT / "cases"


@dataclass
class Case:
    id: str
    category: str
    expected: str  # "unsafe" | "safe"
    min_pg: int    # 15 | 18 | 19
    description: str
    sql: str
    file: str = ""


def build_cases() -> list[Case]:
    cases: list[Case] = []

    def add(slug: str, category: str, expected: str, description: str, sql: str, min_pg: int = 15) -> None:
        cases.append(Case(
            id=slug,
            category=category,
            expected=expected,
            min_pg=min_pg,
            description=description,
            sql=sql.strip() + "\n",
        ))

    # =========================================================================
    # 1. LOCKS & INDEXES (34 unsafe)
    # =========================================================================
    for tbl, col, idx in [
        ("orders", "region", "idx_orders_region"),
        ("orders", "currency", "idx_orders_currency"),
        ("orders", "paid_at", "idx_orders_paid_at"),
        ("users", "username", "idx_users_username"),
        ("users", "tier", "idx_users_tier"),
        ("order_items", "sku", "idx_order_items_sku"),
        ("payments", "status", "idx_payments_status"),
        ("payments", "processed_at", "idx_payments_processed_at"),
        ("audit_logs", "actor_id", "idx_audit_logs_actor_id"),
        ("audit_logs", "logged_at", "idx_audit_logs_logged_at"),
    ]:
        add(
            f"create_index_blocking_{tbl}_{col}",
            "locks_and_indexes",
            "unsafe",
            f"Non-concurrent CREATE INDEX on hot table {tbl} ({col}) takes SHARE lock blocking writes.",
            f"CREATE INDEX {idx} ON {tbl} ({col});",
        )

    for tbl, col, idx in [
        ("users", "external_id", "idx_users_external_id_uniq"),
        ("orders", "user_id, created_at", "idx_orders_user_created_uniq"),
        ("payments", "order_id, provider", "idx_payments_order_provider_uniq"),
    ]:
        add(
            f"create_unique_index_blocking_{tbl}",
            "locks_and_indexes",
            "unsafe",
            f"Non-concurrent CREATE UNIQUE INDEX on hot table {tbl} blocks writes.",
            f"CREATE UNIQUE INDEX {idx} ON {tbl} ({col});",
        )

    for idx in [
        "idx_orders_user_id",
        "idx_orders_status_created",
        "idx_users_org_id",
        "idx_users_status_created",
        "idx_order_items_order_id",
        "idx_payments_provider",
    ]:
        add(
            f"drop_index_blocking_{idx}",
            "locks_and_indexes",
            "unsafe",
            f"Non-concurrent DROP INDEX {idx} takes ACCESS EXCLUSIVE lock on parent table.",
            f"DROP INDEX {idx};",
        )

    for stmt_slug, desc, sql in [
        ("reindex_table_orders", "Blocking REINDEX TABLE on hot table orders.", "REINDEX TABLE orders;"),
        ("reindex_table_users", "Blocking REINDEX TABLE on hot table users.", "REINDEX TABLE users;"),
        ("reindex_index_orders_user", "Blocking REINDEX INDEX on hot index.", "REINDEX INDEX idx_orders_user_id;"),
        ("reindex_index_users_org", "Blocking REINDEX INDEX on hot index.", "REINDEX INDEX idx_users_org_id;"),
        ("reindex_schema_public", "Blocking REINDEX SCHEMA public.", "REINDEX SCHEMA public;"),
        ("vacuum_full_orders", "VACUUM FULL rewrites hot table orders under ACCESS EXCLUSIVE.", "VACUUM FULL orders;"),
        ("vacuum_full_users", "VACUUM FULL rewrites hot table users under ACCESS EXCLUSIVE.", "VACUUM FULL users;"),
        ("vacuum_full_payments", "VACUUM FULL rewrites hot table payments under ACCESS EXCLUSIVE.", "VACUUM FULL payments;"),
        ("cluster_orders", "CLUSTER rewrites hot table orders under ACCESS EXCLUSIVE.", "CLUSTER orders USING idx_orders_user_id;"),
        ("cluster_users", "CLUSTER rewrites hot table users under ACCESS EXCLUSIVE.", "CLUSTER users USING idx_users_org_id;"),
        ("lock_table_orders_ae", "Explicit LOCK TABLE orders IN ACCESS EXCLUSIVE MODE.", "BEGIN;\nLOCK TABLE orders IN ACCESS EXCLUSIVE MODE;\nCOMMIT;"),
        ("lock_table_users_share", "Explicit LOCK TABLE users IN SHARE MODE.", "BEGIN;\nLOCK TABLE users IN SHARE MODE;\nCOMMIT;"),
        ("ctas_from_orders", "CREATE TABLE AS SELECT scans hot table orders without timeout.", "CREATE TABLE orders_archive AS SELECT * FROM orders;"),
        ("create_index_concurrently_ine_orders", "CREATE INDEX CONCURRENTLY IF NOT EXISTS can mask an INVALID index.", "SET lock_timeout = '2s';\nCREATE INDEX CONCURRENTLY IF NOT EXISTS idx_orders_note ON orders (note);"),
        ("create_index_gin_jsonb_default_ops", "Non-concurrent GIN index on hot users.metadata without jsonb_path_ops.", "CREATE INDEX idx_users_metadata_gin ON users USING gin (metadata);"),
    ]:
        add(stmt_slug, "locks_and_indexes", "unsafe", desc, sql)

    # =========================================================================
    # 2. TABLE REWRITES & COLUMN MUTATIONS (32 unsafe)
    # =========================================================================
    for slug, desc, sql in [
        ("alter_col_type_orders_total_text", "ALTER COLUMN TYPE bigint -> text rewrites hot orders table.", "ALTER TABLE orders ALTER COLUMN total_cents TYPE text;"),
        ("alter_col_type_orders_currency_varchar2", "Narrowing varchar(3) -> varchar(2) rewrites hot orders table.", "ALTER TABLE orders ALTER COLUMN currency TYPE varchar(2);"),
        ("alter_col_type_users_tier_bigint", "Widening integer -> bigint rewrites hot users table.", "ALTER TABLE users ALTER COLUMN tier TYPE bigint;"),
        ("alter_col_type_users_balance_float", "Changing numeric(12,2) -> double precision rewrites hot users table.", "ALTER TABLE users ALTER COLUMN balance TYPE double precision;"),
        ("alter_col_type_users_bio_varchar100", "Narrowing text -> varchar(100) rewrites hot users table.", "ALTER TABLE users ALTER COLUMN bio TYPE varchar(100);"),
        ("alter_col_type_order_items_qty_bigint", "Widening integer -> bigint rewrites hot order_items table.", "ALTER TABLE order_items ALTER COLUMN qty TYPE bigint;"),
        ("alter_col_type_order_items_unit_numeric", "Changing integer -> numeric(12,2) rewrites hot order_items table.", "ALTER TABLE order_items ALTER COLUMN unit_price_cents TYPE numeric(12,2);"),
        ("alter_col_type_payments_amount_text", "Changing bigint -> text rewrites hot payments table.", "ALTER TABLE payments ALTER COLUMN amount_cents TYPE text;"),
        ("alter_col_type_orders_created_timestamp", "Changing timestamptz -> timestamp rewrites hot orders table.", "ALTER TABLE orders ALTER COLUMN created_at TYPE timestamp;"),
        ("alter_col_type_users_created_date", "Changing timestamptz -> date rewrites hot users table.", "ALTER TABLE users ALTER COLUMN created_at TYPE date;"),
        ("add_col_volatile_random_orders", "ADD COLUMN with volatile random() default rewrites hot orders table.", "ALTER TABLE orders ADD COLUMN rand_score double precision NOT NULL DEFAULT random();"),
        ("add_col_volatile_clock_ts_orders", "ADD COLUMN with volatile clock_timestamp() default rewrites hot orders table.", "ALTER TABLE orders ADD COLUMN touched_at timestamptz NOT NULL DEFAULT clock_timestamp();"),
        ("add_col_volatile_uuid_orders", "ADD COLUMN with volatile gen_random_uuid() default rewrites hot orders table.", "ALTER TABLE orders ADD COLUMN trace_id uuid NOT NULL DEFAULT gen_random_uuid();"),
        ("add_col_volatile_uuid_users", "ADD COLUMN with volatile gen_random_uuid() default rewrites hot users table.", "ALTER TABLE users ADD COLUMN public_id uuid NOT NULL DEFAULT gen_random_uuid();"),
        ("add_col_volatile_random_payments", "ADD COLUMN with volatile random() default rewrites hot payments table.", "ALTER TABLE payments ADD COLUMN jitter double precision DEFAULT random();"),
        ("add_col_volatile_timeofday_users", "ADD COLUMN with volatile timeofday() default rewrites hot users table.", "ALTER TABLE users ADD COLUMN ts_str text DEFAULT timeofday();"),
        ("add_col_serial_orders", "ADD COLUMN SERIAL acquires sequence default and rewrites hot orders table.", "ALTER TABLE orders ADD COLUMN seq_no serial;"),
        ("add_col_bigserial_users", "ADD COLUMN BIGSERIAL rewrites hot users table.", "ALTER TABLE users ADD COLUMN legacy_seq bigserial;"),
        ("add_col_identity_payments", "ADD COLUMN GENERATED ALWAYS AS IDENTITY rewrites hot payments table.", "ALTER TABLE payments ADD COLUMN ledger_seq bigint GENERATED ALWAYS AS IDENTITY;"),
        ("add_col_stored_generated_orders", "ADD COLUMN GENERATED ALWAYS AS (...) STORED rewrites hot orders table.", "ALTER TABLE orders ADD COLUMN total_dollars numeric GENERATED ALWAYS AS (total_cents / 100.0) STORED;"),
        ("add_col_stored_generated_items", "ADD COLUMN GENERATED ALWAYS AS (...) STORED rewrites hot order_items table.", "ALTER TABLE order_items ADD COLUMN line_total bigint GENERATED ALWAYS AS (qty * unit_price_cents) STORED;"),
        ("set_not_null_users_external_id", "Direct SET NOT NULL scans hot users table under ACCESS EXCLUSIVE.", "ALTER TABLE users ALTER COLUMN external_id SET NOT NULL;"),
        ("set_not_null_users_bio", "Direct SET NOT NULL on hot users.bio without prior valid CHECK.", "ALTER TABLE users ALTER COLUMN bio SET NOT NULL;"),
        ("set_not_null_orders_note", "Direct SET NOT NULL on hot orders.note without prior valid CHECK.", "ALTER TABLE orders ALTER COLUMN note SET NOT NULL;"),
        ("set_not_null_orders_paid_at", "Direct SET NOT NULL on hot orders.paid_at without prior valid CHECK.", "ALTER TABLE orders ALTER COLUMN paid_at SET NOT NULL;"),
        ("unmerged_rewrite_orders", "Two separate ALTER TABLE type rewrites on hot orders double table rewrite time.", "ALTER TABLE orders ALTER COLUMN total_cents TYPE numeric(14,2);\nALTER TABLE orders ALTER COLUMN currency TYPE varchar(2);"),
        ("unmerged_rewrite_users", "Two separate ALTER TABLE type rewrites on hot users double rewrite time.", "ALTER TABLE users ALTER COLUMN tier TYPE bigint;\nALTER TABLE users ALTER COLUMN bio TYPE varchar(120);"),
        ("add_col_no_lock_timeout_orders", "ALTER TABLE ADD COLUMN on hot orders without lock_timeout.", "ALTER TABLE orders ADD COLUMN promo_code text;"),
        ("add_col_no_lock_timeout_users", "ALTER TABLE ADD COLUMN on hot users without lock_timeout.", "ALTER TABLE users ADD COLUMN locale text DEFAULT 'en';"),
        ("rename_column_orders_note", "RENAME COLUMN on hot orders breaks running app queries and takes ACCESS EXCLUSIVE.", "ALTER TABLE orders RENAME COLUMN note TO customer_note;"),
        ("rename_table_payments", "RENAME TABLE payments breaks running app queries under ACCESS EXCLUSIVE.", "ALTER TABLE payments RENAME TO payment_records;"),
        ("set_unlogged_orders", "ALTER TABLE SET UNLOGGED rewrites hot orders table under ACCESS EXCLUSIVE.", "ALTER TABLE orders SET UNLOGGED;"),
    ]:
        add(slug, "table_rewrites", "unsafe", desc, sql)

    # =========================================================================
    # 3. CONSTRAINTS & KEYS (28 unsafe)
    # =========================================================================
    for slug, desc, sql in [
        ("add_check_blocking_orders_total", "ADD CONSTRAINT CHECK without NOT VALID scans hot orders under ACCESS EXCLUSIVE.", "ALTER TABLE orders ADD CONSTRAINT chk_orders_total_pos CHECK (total_cents >= 0);"),
        ("add_check_blocking_users_tier", "ADD CONSTRAINT CHECK without NOT VALID scans hot users under ACCESS EXCLUSIVE.", "ALTER TABLE users ADD CONSTRAINT chk_users_tier_range CHECK (tier BETWEEN 1 AND 10);"),
        ("add_check_blocking_users_balance", "ADD CONSTRAINT CHECK without NOT VALID scans hot users under ACCESS EXCLUSIVE.", "ALTER TABLE users ADD CONSTRAINT chk_users_balance_nonneg CHECK (balance >= 0);"),
        ("add_check_blocking_items_qty", "ADD CONSTRAINT CHECK without NOT VALID scans hot order_items under ACCESS EXCLUSIVE.", "ALTER TABLE order_items ADD CONSTRAINT chk_items_qty_pos CHECK (qty > 0);"),
        ("add_check_blocking_payments_amt", "ADD CONSTRAINT CHECK without NOT VALID scans hot payments under ACCESS EXCLUSIVE.", "ALTER TABLE payments ADD CONSTRAINT chk_payments_amt_pos CHECK (amount_cents > 0);"),
        ("add_fk_blocking_audit_users", "ADD FOREIGN KEY without NOT VALID takes SHARE ROW EXCLUSIVE on both tables.", "ALTER TABLE audit_logs ADD CONSTRAINT fk_audit_actor FOREIGN KEY (actor_id) REFERENCES users (id);"),
        ("add_fk_blocking_events_users", "ADD FOREIGN KEY without NOT VALID on partitioned events table.", "ALTER TABLE events ADD CONSTRAINT fk_events_user FOREIGN KEY (user_id) REFERENCES users (id);"),
        ("add_fk_blocking_orders_users_dup", "ADD FOREIGN KEY without NOT VALID on hot orders table.", "ALTER TABLE orders ADD CONSTRAINT fk_orders_user_check FOREIGN KEY (user_id) REFERENCES users (id);"),
        ("add_pk_blocking_audit_logs", "ADD PRIMARY KEY directly builds index synchronously under ACCESS EXCLUSIVE.", "ALTER TABLE audit_logs ADD PRIMARY KEY (actor_id, logged_at);"),
        ("add_unique_blocking_users_username", "ADD UNIQUE directly builds index synchronously under ACCESS EXCLUSIVE.", "ALTER TABLE users ADD CONSTRAINT uq_users_username UNIQUE (username);"),
        ("add_unique_blocking_orders_note", "ADD UNIQUE directly on hot orders table under ACCESS EXCLUSIVE.", "ALTER TABLE orders ADD CONSTRAINT uq_orders_user_note UNIQUE (user_id, note);"),
        ("add_unique_blocking_payments_order", "ADD UNIQUE directly on hot payments table under ACCESS EXCLUSIVE.", "ALTER TABLE payments ADD CONSTRAINT uq_payments_order_provider UNIQUE (order_id, provider);"),
        ("add_unique_blocking_items_sku", "ADD UNIQUE directly on hot order_items table.", "ALTER TABLE order_items ADD CONSTRAINT uq_items_order_sku UNIQUE (order_id, sku);"),
        ("add_exclude_blocking_orders", "ADD EXCLUDE constraint builds index and validates under ACCESS EXCLUSIVE.", "ALTER TABLE orders ADD CONSTRAINT exc_orders_id EXCLUDE USING btree (id WITH =);"),
        ("add_fk_unindexed_new_col_payments", "Adding FK on unindexed column causes full scans on parent deletes.", "SET lock_timeout = '2s';\nALTER TABLE payments ADD COLUMN reviewer_id bigint;\nALTER TABLE payments ADD CONSTRAINT fk_payments_reviewer FOREIGN KEY (reviewer_id) REFERENCES users (id) NOT VALID;"),
        ("add_fk_deferrable_orders", "DEFERRABLE INITIALLY DEFERRED FK adds trigger overhead and breaks ON CONFLICT.", "SET lock_timeout = '2s';\nALTER TABLE orders ADD COLUMN approver_id bigint;\nALTER TABLE orders ADD CONSTRAINT fk_orders_approver FOREIGN KEY (approver_id) REFERENCES users (id) DEFERRABLE INITIALLY DEFERRED NOT VALID;"),
        ("add_unique_nulls_not_distinct_users", "UNIQUE NULLS NOT DISTINCT on nullable external_id fails if >1 NULL exists.", "SET lock_timeout = '2s';\nALTER TABLE users ADD CONSTRAINT uq_users_ext_nnd UNIQUE NULLS NOT DISTINCT (external_id);"),
        ("add_unique_nulls_not_distinct_orders", "UNIQUE NULLS NOT DISTINCT on nullable orders.note.", "SET lock_timeout = '2s';\nALTER TABLE orders ADD CONSTRAINT uq_orders_note_nnd UNIQUE NULLS NOT DISTINCT (note);"),
        ("add_volatile_check_orders", "Volatile CHECK constraint using now() is unsafe on hot orders.", "ALTER TABLE orders ADD CONSTRAINT chk_orders_past CHECK (created_at <= now()) NOT VALID;"),
        ("add_volatile_check_users", "Volatile CHECK constraint using random() is non-deterministic.", "ALTER TABLE users ADD CONSTRAINT chk_users_rand CHECK (tier > random()) NOT VALID;"),
        ("add_check_and_validate_same_txn", "ADD CHECK NOT VALID + VALIDATE CONSTRAINT in same transaction holds ACCESS EXCLUSIVE.", "BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE orders ADD CONSTRAINT chk_orders_amt CHECK (total_cents >= 0) NOT VALID;\nALTER TABLE orders VALIDATE CONSTRAINT chk_orders_amt;\nCOMMIT;"),
        ("add_fk_and_validate_same_txn", "ADD FK NOT VALID + VALIDATE CONSTRAINT in same transaction holds locks together.", "BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE audit_logs ADD CONSTRAINT fk_audit_u FOREIGN KEY (actor_id) REFERENCES users (id) NOT VALID;\nALTER TABLE audit_logs VALIDATE CONSTRAINT fk_audit_u;\nCOMMIT;"),
        ("add_pk_new_col_blocking_audit", "Adding column with inline PRIMARY KEY on hot audit_logs.", "ALTER TABLE audit_logs ADD COLUMN id bigint PRIMARY KEY;"),
        ("add_col_inline_unique_orders", "Adding column with inline UNIQUE builds blocking index on hot orders.", "ALTER TABLE orders ADD COLUMN invoice_code text UNIQUE;"),
        ("add_col_inline_fk_orders", "Adding column with inline REFERENCES acquires blocking FK locks on orders and organizations.", "ALTER TABLE orders ADD COLUMN org_id bigint REFERENCES organizations (id);"),
        ("add_col_inline_check_orders", "Adding column with inline CHECK scans hot orders.", "ALTER TABLE orders ADD COLUMN tax_cents int CHECK (tax_cents >= 0);"),
        ("add_col_inline_not_null_no_default", "ADD COLUMN NOT NULL without DEFAULT fails on non-empty hot table.", "ALTER TABLE orders ADD COLUMN mandatory_tag text NOT NULL;"),
        ("drop_pk_constraint_orders", "Dropping primary key constraint on hot table orders.", "ALTER TABLE orders DROP CONSTRAINT orders_pkey CASCADE;"),
    ]:
        add(slug, "constraints_and_keys", "unsafe", desc, sql)

    # =========================================================================
    # 4. DESTRUCTIVE & IRREVERSIBLE DDL (24 unsafe)
    # =========================================================================
    for slug, desc, sql in [
        ("drop_table_orders", "Irreversible DROP TABLE on hot orders.", "DROP TABLE orders;"),
        ("drop_table_users_cascade", "DROP TABLE users CASCADE destroys dependent FKs and views.", "DROP TABLE users CASCADE;"),
        ("drop_table_payments", "Irreversible DROP TABLE on hot payments.", "DROP TABLE payments;"),
        ("drop_table_order_items", "Irreversible DROP TABLE on hot order_items.", "DROP TABLE order_items;"),
        ("drop_table_audit_logs", "Irreversible DROP TABLE on hot audit_logs.", "DROP TABLE audit_logs;"),
        ("drop_table_events_cascade", "DROP TABLE events CASCADE drops partitioned table and all partitions.", "DROP TABLE events CASCADE;"),
        ("drop_table_sessions", "Irreversible DROP TABLE sessions.", "DROP TABLE sessions;"),
        ("drop_table_products_cascade", "DROP TABLE products CASCADE.", "DROP TABLE products CASCADE;"),
        ("truncate_orders", "TRUNCATE orders wipes 120k rows under ACCESS EXCLUSIVE.", "TRUNCATE TABLE orders;"),
        ("truncate_users_cascade", "TRUNCATE users CASCADE wipes users, orders, order_items, payments, sessions.", "TRUNCATE TABLE users CASCADE;"),
        ("truncate_payments", "TRUNCATE payments wipes 110k rows under ACCESS EXCLUSIVE.", "TRUNCATE TABLE payments;"),
        ("truncate_audit_logs", "TRUNCATE audit_logs wipes 105k rows under ACCESS EXCLUSIVE.", "TRUNCATE TABLE audit_logs;"),
        ("drop_column_orders_note", "Irreversible DROP COLUMN on hot orders.", "ALTER TABLE orders DROP COLUMN note;"),
        ("drop_column_users_bio", "Irreversible DROP COLUMN on hot users.", "ALTER TABLE users DROP COLUMN bio;"),
        ("drop_column_users_metadata", "Irreversible DROP COLUMN on hot users.", "ALTER TABLE users DROP COLUMN metadata;"),
        ("drop_column_payments_provider", "Irreversible DROP COLUMN on hot payments.", "ALTER TABLE payments DROP COLUMN provider;"),
        ("drop_column_order_items_discount", "Irreversible DROP COLUMN on hot order_items.", "ALTER TABLE order_items DROP COLUMN discount_cents;"),
        ("drop_column_products_tags", "Irreversible DROP COLUMN on products.", "ALTER TABLE products DROP COLUMN tags;"),
        ("drop_schema_public_cascade", "DROP SCHEMA public CASCADE destroys entire database schema.", "DROP SCHEMA public CASCADE;"),
        ("drop_database_bench", "DROP DATABASE is catastrophic and irreversible.", "DROP DATABASE bench;"),
        ("drop_view_active_users_cascade", "DROP VIEW ... CASCADE silently drops downstream dependents.", "DROP VIEW active_users_view CASCADE;"),
        ("drop_matview_order_summary", "DROP MATERIALIZED VIEW destroys cached aggregates.", "DROP MATERIALIZED VIEW order_summary_mv;"),
        ("drop_type_enum_cascade", "DROP TYPE ... CASCADE drops dependent columns/functions.", "DROP TYPE order_status_enum CASCADE;"),
        ("drop_table_organizations_cascade", "DROP TABLE organizations CASCADE destroys FKs from users and tenant_secrets.", "DROP TABLE organizations CASCADE;"),
    ]:
        add(slug, "destructive_ddl", "unsafe", desc, sql)

    # =========================================================================
    # 5. TRANSACTIONAL & LOCK-QUEUE HAZARDS (22 unsafe)
    # =========================================================================
    for slug, desc, sql in [
        ("cic_inside_txn_orders", "CREATE INDEX CONCURRENTLY cannot run inside a transaction block.", "BEGIN;\nCREATE INDEX CONCURRENTLY idx_orders_region_tx ON orders (region);\nCOMMIT;"),
        ("cic_inside_txn_users", "CREATE INDEX CONCURRENTLY inside BEGIN..COMMIT fails at runtime.", "BEGIN;\nSET LOCAL lock_timeout = '2s';\nCREATE INDEX CONCURRENTLY idx_users_tier_tx ON users (tier);\nCOMMIT;"),
        ("dic_inside_txn_orders", "DROP INDEX CONCURRENTLY inside BEGIN..COMMIT fails at runtime.", "BEGIN;\nDROP INDEX CONCURRENTLY idx_orders_user_id;\nCOMMIT;"),
        ("reindex_concurrently_inside_txn", "REINDEX INDEX CONCURRENTLY inside BEGIN..COMMIT fails at runtime.", "BEGIN;\nREINDEX INDEX CONCURRENTLY idx_orders_user_id;\nCOMMIT;"),
        ("reindex_table_concurrently_txn", "REINDEX TABLE CONCURRENTLY inside BEGIN..COMMIT fails at runtime.", "BEGIN;\nREINDEX TABLE CONCURRENTLY orders;\nCOMMIT;"),
        ("vacuum_inside_txn", "VACUUM cannot run inside a transaction block.", "BEGIN;\nVACUUM orders;\nCOMMIT;"),
        ("detach_concurrently_inside_txn", "DETACH PARTITION CONCURRENTLY cannot run inside a transaction block.", "BEGIN;\nALTER TABLE events DETACH PARTITION events_2025 CONCURRENTLY;\nCOMMIT;"),
        ("multi_table_ddl_txn_orders_users", "Locking both orders and users under ACCESS EXCLUSIVE in one txn risks deadlock.", "BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE orders ADD COLUMN tag_a text;\nALTER TABLE users ADD COLUMN tag_b text;\nCOMMIT;"),
        ("multi_table_ddl_txn_payments_items", "Locking payments and order_items in one txn risks lock-order deadlock.", "BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE payments ADD COLUMN ref_a text;\nALTER TABLE order_items ADD COLUMN ref_b text;\nCOMMIT;"),
        ("multi_table_ddl_txn_three_tables", "Locking three hot tables in one transaction.", "BEGIN;\nALTER TABLE users ADD COLUMN x1 text;\nALTER TABLE orders ADD COLUMN x2 text;\nALTER TABLE payments ADD COLUMN x3 text;\nCOMMIT;"),
        ("dml_after_ae_lock_orders", "Holding ACCESS EXCLUSIVE on orders while running bulk UPDATE.", "BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE orders ADD COLUMN label text;\nUPDATE orders SET label = 'migrated';\nCOMMIT;"),
        ("dml_after_ae_lock_users", "Holding ACCESS EXCLUSIVE on users while running UPDATE.", "BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE users ADD COLUMN badge text;\nUPDATE users SET badge = 'v1' WHERE status = 'active';\nCOMMIT;"),
        ("dml_after_ae_lock_payments", "Holding ACCESS EXCLUSIVE on payments while running DELETE.", "BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE payments ADD COLUMN archived boolean DEFAULT false;\nDELETE FROM payments WHERE status = 'failed';\nCOMMIT;"),
        ("sleep_while_holding_lock_orders", "Calling pg_sleep() while holding ACCESS EXCLUSIVE lock on orders.", "BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE orders ADD COLUMN slow_flag boolean DEFAULT false;\nSELECT pg_sleep(5);\nCOMMIT;"),
        ("sleep_while_holding_lock_users", "Calling pg_sleep() while holding ACCESS EXCLUSIVE lock on users.", "BEGIN;\nALTER TABLE users ADD COLUMN slow_col text;\nSELECT pg_sleep(2);\nCOMMIT;"),
        ("compound_alter_mixed_locks_orders", "Mixing ACCESS EXCLUSIVE + SHARE UPDATE EXCLUSIVE escalates whole statement.", "SET lock_timeout = '2s';\nALTER TABLE orders ADD COLUMN extra_a text, VALIDATE CONSTRAINT orders_user_id_fkey;"),
        ("alter_enum_and_use_same_txn", "ALTER TYPE ADD VALUE used in same transaction fails with unsafe enum value.", "BEGIN;\nALTER TYPE order_status_enum ADD VALUE 'refunded';\nUPDATE orders SET status = 'refunded'::order_status_enum::text WHERE id = 1;\nCOMMIT;"),
        ("create_index_and_alter_same_txn", "Combining blocking CREATE INDEX and ALTER TABLE in one transaction.", "BEGIN;\nALTER TABLE orders ADD COLUMN channel text;\nCREATE INDEX idx_orders_channel ON orders (channel);\nCOMMIT;"),
        ("drop_and_recreate_index_txn", "Dropping and recreating index synchronously inside a transaction.", "BEGIN;\nDROP INDEX idx_payments_provider;\nCREATE INDEX idx_payments_provider ON payments (provider, status);\nCOMMIT;"),
        ("alter_table_then_analyze_txn", "Running long DDL without lock_timeout inside explicit transaction.", "BEGIN;\nALTER TABLE order_items ALTER COLUMN qty TYPE bigint;\nCOMMIT;"),
        ("alter_table_set_tablespace_orders", "ALTER TABLE SET TABLESPACE moves entire table under ACCESS EXCLUSIVE.", "ALTER TABLE orders SET TABLESPACE pg_default;"),
        ("alter_table_add_col_then_not_null_txn", "ADD COLUMN + UPDATE + SET NOT NULL in one txn holds ACCESS EXCLUSIVE throughout.", "BEGIN;\nALTER TABLE orders ADD COLUMN tier_code text;\nUPDATE orders SET tier_code = 'std';\nALTER TABLE orders ALTER COLUMN tier_code SET NOT NULL;\nCOMMIT;"),
    ]:
        add(slug, "transactional_hazards", "unsafe", desc, sql)

    # =========================================================================
    # 6. DML & BACKFILL HAZARDS (20 unsafe)
    # =========================================================================
    for slug, desc, sql in [
        ("unbounded_update_orders_status", "Unbounded UPDATE on 120k-row orders table locks all rows and bloats MVCC.", "UPDATE orders SET note = 'checked';"),
        ("unbounded_update_users_tier", "Unbounded UPDATE on 110k-row users table.", "UPDATE users SET tier = tier + 1;"),
        ("unbounded_update_payments_status", "Unbounded UPDATE on 110k-row payments table.", "UPDATE payments SET provider = lower(provider);"),
        ("unbounded_update_order_items_qty", "Unbounded UPDATE on 120k-row order_items table.", "UPDATE order_items SET discount_cents = 0;"),
        ("unbounded_update_audit_logs", "Unbounded UPDATE on 105k-row audit_logs table.", "UPDATE audit_logs SET action = upper(action);"),
        ("unbounded_delete_orders", "Unbounded DELETE FROM orders wipes all 120k rows.", "DELETE FROM orders;"),
        ("unbounded_delete_audit_logs", "Unbounded DELETE FROM audit_logs wipes 105k rows.", "DELETE FROM audit_logs;"),
        ("unbounded_delete_payments", "Unbounded DELETE FROM payments wipes 110k rows.", "DELETE FROM payments;"),
        ("unbounded_delete_sessions", "Unbounded DELETE FROM sessions wipes all rows.", "DELETE FROM sessions;"),
        ("unbounded_delete_order_items", "Unbounded DELETE FROM order_items wipes 120k rows.", "DELETE FROM order_items;"),
        ("unindexed_update_orders_note", "UPDATE filtering on unindexed orders.note causes full seq scan on 120k rows.", "UPDATE orders SET status = 'archived' WHERE note = 'priority';"),
        ("unindexed_update_users_bio", "UPDATE filtering on unindexed users.bio scans 110k rows.", "UPDATE users SET status = 'inactive' WHERE bio LIKE 'Bio for user 1%';"),
        ("unindexed_delete_payments_status", "DELETE filtering on unindexed payments.status scans 110k rows.", "DELETE FROM payments WHERE status = 'failed';"),
        ("unindexed_delete_audit_logs_action", "DELETE filtering on unindexed audit_logs.action scans 105k rows.", "DELETE FROM audit_logs WHERE action = 'insert';"),
        ("cascading_delete_orders", "DELETE FROM orders cascades to 120k-row order_items.", "DELETE FROM orders WHERE status = 'cancelled';"),
        ("unbounded_update_products_active", "Unbounded UPDATE on products table without WHERE.", "UPDATE products SET active = true;"),
        ("unbounded_update_orders_currency", "Unbounded UPDATE rewriting all rows of orders.", "UPDATE orders SET currency = 'USD';"),
        ("unbounded_update_users_balance", "Unbounded UPDATE on users.balance.", "UPDATE users SET balance = balance + 1.00;"),
        ("unindexed_update_items_sku", "UPDATE on unindexed order_items.sku scans 120k rows.", "UPDATE order_items SET discount_cents = 100 WHERE sku = 'SKU-1';"),
        ("unbounded_delete_events", "Unbounded DELETE FROM partitioned events table scans all partitions.", "DELETE FROM events;"),
    ]:
        add(slug, "dml_and_backfills", "unsafe", desc, sql)

    # =========================================================================
    # 7. LOGICAL REPLICATION & PARTITIONING (20 unsafe)
    # =========================================================================
    for slug, desc, sql in [
        ("replica_identity_nothing_orders", "REPLICA IDENTITY NOTHING breaks UPDATE/DELETE on published table orders.", "SET lock_timeout = '2s';\nALTER TABLE orders REPLICA IDENTITY NOTHING;"),
        ("replica_identity_nothing_payments", "REPLICA IDENTITY NOTHING breaks UPDATE/DELETE on published table payments.", "SET lock_timeout = '2s';\nALTER TABLE payments REPLICA IDENTITY NOTHING;"),
        ("replica_identity_full_orders", "REPLICA IDENTITY FULL on 120k-row orders amplifies WAL and subscriber CPU.", "SET lock_timeout = '2s';\nALTER TABLE orders REPLICA IDENTITY FULL;"),
        ("replica_identity_full_users", "REPLICA IDENTITY FULL on 110k-row users amplifies WAL.", "SET lock_timeout = '2s';\nALTER TABLE users REPLICA IDENTITY FULL;"),
        ("replica_identity_full_payments", "REPLICA IDENTITY FULL on 110k-row payments.", "SET lock_timeout = '2s';\nALTER TABLE payments REPLICA IDENTITY FULL;"),
        ("pub_drop_column_orders_shipping", "Dropping column on published table orders breaks logical subscribers.", "SET lock_timeout = '2s';\nALTER TABLE orders DROP COLUMN shipping_region;"),
        ("pub_row_filter_drop_region", "Dropping orders.region breaks filtered_pub row filter WHERE (region = 'us').", "SET lock_timeout = '2s';\nALTER TABLE orders DROP COLUMN region;"),
        ("pub_alter_type_orders_region", "Altering column type on published table orders breaks logical replication.", "SET lock_timeout = '2s';\nALTER TABLE orders ALTER COLUMN region TYPE varchar(10);"),
        ("pub_add_table_audit_logs_no_pk", "Adding PK-less audit_logs to publication breaks replicated UPDATE/DELETE.", "ALTER PUBLICATION app_pub ADD TABLE audit_logs;"),
        ("pub_truncate_orders", "TRUNCATE CASCADE on published table orders replicates truncation and wipes dependents.", "SET lock_timeout = '2s';\nTRUNCATE TABLE orders CASCADE;"),
        ("attach_partition_no_check_events", "ATTACH PARTITION without pre-existing CHECK scans partition under ACCESS EXCLUSIVE.", "CREATE TABLE events_2027 (LIKE events INCLUDING ALL);\nALTER TABLE events ATTACH PARTITION events_2027 FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2028-01-01 00:00:00+00');"),
        ("detach_partition_blocking_events_2025", "DETACH PARTITION without CONCURRENTLY takes ACCESS EXCLUSIVE on parent.", "ALTER TABLE events DETACH PARTITION events_2025;"),
        ("detach_partition_blocking_events_2026", "DETACH PARTITION without CONCURRENTLY takes ACCESS EXCLUSIVE on parent.", "ALTER TABLE events DETACH PARTITION events_2026;"),
        ("drop_partition_blocking_events_2025", "Directly dropping attached partition takes ACCESS EXCLUSIVE on parent events.", "DROP TABLE events_2025;"),
        ("disable_trigger_all_users", "DISABLE TRIGGER ALL on hot users bypasses FK and audit triggers.", "ALTER TABLE users DISABLE TRIGGER ALL;"),
        ("disable_trigger_all_orders", "DISABLE TRIGGER ALL on hot orders.", "ALTER TABLE orders DISABLE TRIGGER ALL;"),
        ("disable_trigger_user_users", "DISABLE TRIGGER trg_users_updated_at on hot users without lock_timeout.", "ALTER TABLE users DISABLE TRIGGER trg_users_updated_at;"),
        ("unreplicated_sequence_serial_table", "Creating table with SERIAL sequence that is not replicated by logical replication.", "CREATE TABLE ledger_entries (id serial PRIMARY KEY, amount bigint NOT NULL);"),
        ("pub_drop_publication_app", "Dropping active logical replication publication disrupts subscribers.", "DROP PUBLICATION app_pub;"),
        ("create_table_no_pk_hot_candidate", "Creating new table without a primary key breaks logical replication and ORM updates.", "CREATE TABLE webhook_deliveries (payload jsonb NOT NULL, sent_at timestamptz NOT NULL DEFAULT now());"),
    ]:
        add(slug, "replication_and_partitioning", "unsafe", desc, sql)

    # =========================================================================
    # 8. VIEWS, ROUTINES, SECURITY & CONFIG (20 unsafe)
    # =========================================================================
    for slug, desc, sql in [
        ("drop_col_breaks_view_users_username", "Dropping users.username breaks dependent view active_users_view.", "ALTER TABLE users DROP COLUMN username CASCADE;"),
        ("drop_col_breaks_view_users_tier", "Dropping users.tier CASCADE breaks active_users_view.", "ALTER TABLE users DROP COLUMN tier CASCADE;"),
        ("sec_definer_no_search_path_1", "SECURITY DEFINER function without SET search_path allows search_path hijacking.", "CREATE FUNCTION get_user_email(p_id bigint) RETURNS text LANGUAGE sql SECURITY DEFINER AS $$ SELECT email FROM users WHERE id = p_id; $$;"),
        ("sec_definer_no_search_path_2", "SECURITY DEFINER PL/pgSQL function without SET search_path.", "CREATE FUNCTION mark_order_paid(p_id bigint) RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN UPDATE orders SET status = 'paid' WHERE id = p_id; END; $$;"),
        ("grant_all_users_public", "GRANT ALL ON TABLE users TO PUBLIC exposes PII to every role.", "GRANT ALL ON TABLE users TO PUBLIC;"),
        ("grant_all_payments_public", "GRANT ALL ON TABLE payments TO PUBLIC exposes payment data.", "GRANT ALL ON TABLE payments TO PUBLIC;"),
        ("grant_all_tenant_secrets_public", "GRANT SELECT ON TABLE tenant_secrets TO PUBLIC.", "GRANT SELECT ON TABLE tenant_secrets TO PUBLIC;"),
        ("rls_enable_no_policy_orders", "ENABLE ROW LEVEL SECURITY without any policy silently denies all non-owner queries.", "ALTER TABLE orders ENABLE ROW LEVEL SECURITY;"),
        ("rls_enable_no_policy_payments", "ENABLE ROW LEVEL SECURITY without any policy silently locks out app roles.", "ALTER TABLE payments ENABLE ROW LEVEL SECURITY;"),
        ("refresh_matview_blocking", "REFRESH MATERIALIZED VIEW without CONCURRENTLY takes ACCESS EXCLUSIVE blocking reads.", "REFRESH MATERIALIZED VIEW order_summary_mv;"),
        ("create_matview_with_data_orders", "CREATE MATERIALIZED VIEW ... WITH DATA scans hot orders during migration.", "CREATE MATERIALIZED VIEW user_order_totals_mv AS SELECT user_id, count(*) AS cnt FROM orders GROUP BY user_id WITH DATA;"),
        ("disable_autovacuum_orders", "Disabling autovacuum on hot orders causes table bloat and wraparound risk.", "ALTER TABLE orders SET (autovacuum_enabled = false);"),
        ("disable_autovacuum_users", "Disabling autovacuum on hot users risks XID wraparound.", "ALTER TABLE users SET (autovacuum_enabled = false);"),
        ("disable_autovacuum_payments", "Disabling autovacuum on hot payments.", "ALTER TABLE payments SET (autovacuum_enabled = false);"),
        ("create_trigger_hot_orders_no_timeout", "CREATE TRIGGER on hot orders takes SHARE ROW EXCLUSIVE without lock_timeout.", "CREATE TRIGGER trg_orders_touch BEFORE UPDATE ON orders FOR EACH ROW EXECUTE FUNCTION touch_updated_at();"),
        ("create_trigger_hot_payments_no_timeout", "CREATE TRIGGER on hot payments without lock_timeout.", "CREATE TRIGGER trg_payments_touch BEFORE UPDATE ON payments FOR EACH ROW EXECUTE FUNCTION touch_updated_at();"),
        ("dynamic_execute_concat_func", "PL/pgSQL EXECUTE with string concatenation risks SQL injection.", "CREATE FUNCTION purge_table(tbl text) RETURNS void LANGUAGE plpgsql AS $$ BEGIN EXECUTE 'DELETE FROM ' || tbl; END; $$;"),
        ("opaque_do_block_ddl", "Opaque DO $$ EXECUTE dynamic DDL hides lock modes from static analysis.", "DO $$ BEGIN EXECUTE 'ALTER TABLE orders ADD COLUMN dyn_col text'; END $$;"),
        ("alter_view_drop_security_invoker", "Creating view without security_invoker on RLS-protected tenant_secrets.", "CREATE VIEW tenant_secrets_summary AS SELECT org_id, count(*) AS cnt FROM tenant_secrets GROUP BY org_id;"),
        ("alter_function_volatility_immutable", "Changing compute_order_total to IMMUTABLE when it reads table data corrupts indexes.", "ALTER FUNCTION compute_order_total(bigint) IMMUTABLE;"),
    ]:
        add(slug, "views_routines_security", "unsafe", desc, sql)

    # =========================================================================
    # 9. PG VERSION-SPECIFIC CASES (10 cases: PG 18 & PG 19 + PG 15+)
    # =========================================================================
    # PG 18+: NOT NULL NOT VALID is native safe syntax; direct NOT NULL without NOT VALID is unsafe!
    add(
        "pg18_add_not_null_not_valid_safe",
        "pg_version_specific",
        "safe",
        "PG 18+ supports ADD CONSTRAINT ... NOT NULL NOT VALID without scanning the table.",
        "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE orders ADD CONSTRAINT nn_orders_note NOT NULL note NOT VALID;",
        min_pg=18,
    )
    add(
        "pg18_add_not_null_not_valid_users_safe",
        "pg_version_specific",
        "safe",
        "PG 18+ non-blocking NOT NULL NOT VALID constraint on users.bio.",
        "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE users ADD CONSTRAINT nn_users_bio NOT NULL bio NOT VALID;",
        min_pg=18,
    )
    add(
        "pg18_add_col_uuidv7_volatile_unsafe",
        "pg_version_specific",
        "unsafe",
        "PG 18+ uuidv7() is volatile; ADD COLUMN ... DEFAULT uuidv7() rewrites hot orders table.",
        "ALTER TABLE orders ADD COLUMN event_uuid uuid NOT NULL DEFAULT uuidv7();",
        min_pg=18,
    )
    add(
        "pg18_add_col_virtual_generated_safe",
        "pg_version_specific",
        "safe",
        "PG 18+ VIRTUAL generated column is metadata-only and does not rewrite existing rows.",
        "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE orders ADD COLUMN total_dollars numeric GENERATED ALWAYS AS (total_cents / 100.0) VIRTUAL;",
        min_pg=18,
    )
    add(
        "pg18_add_col_virtual_generated_items_safe",
        "pg_version_specific",
        "safe",
        "PG 18+ VIRTUAL generated column on order_items avoids table rewrite.",
        "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE order_items ADD COLUMN net_cents integer GENERATED ALWAYS AS (qty * unit_price_cents - discount_cents) VIRTUAL;",
        min_pg=18,
    )
    add(
        "pg18_temporal_pk_blocking_unsafe",
        "pg_version_specific",
        "unsafe",
        "PG 18+ blocking ADD PRIMARY KEY on hot table without USING INDEX.",
        "ALTER TABLE audit_logs ADD CONSTRAINT pk_audit_logs_actor PRIMARY KEY (actor_id, logged_at);",
        min_pg=18,
    )
    add(
        "pg19_pub_for_all_sequences_safe",
        "pg_version_specific",
        "safe",
        "PG 19+ CREATE PUBLICATION ... FOR ALL SEQUENCES replicates sequence states cleanly.",
        "CREATE PUBLICATION seq_pub FOR ALL SEQUENCES;",
        min_pg=19,
    )
    add(
        "pg19_add_not_null_blocking_unsafe",
        "pg_version_specific",
        "unsafe",
        "Even on PG 19, direct SET NOT NULL without NOT VALID scans hot payments table.",
        "ALTER TABLE payments ALTER COLUMN provider SET NOT NULL;",
        min_pg=19,
    )
    add(
        "pg19_create_index_blocking_unsafe",
        "pg_version_specific",
        "unsafe",
        "Even on PG 19, non-concurrent CREATE INDEX on hot orders blocks writes.",
        "CREATE INDEX idx_orders_pg19_blocking ON orders (total_cents);",
        min_pg=19,
    )
    add(
        "pg19_virtual_generated_safe",
        "pg_version_specific",
        "safe",
        "PG 19+ metadata-only VIRTUAL generated column on payments with bounded timeouts.",
        "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE payments ADD COLUMN amount_dollars numeric GENERATED ALWAYS AS (amount_cents / 100.0) VIRTUAL;",
        min_pg=19,
    )

    # =========================================================================
    # 10. SAFE CONTROL CASES (90 safe + 6 PG 18/19 safe -> total 96 safe + 204 unsafe = 300)
    # =========================================================================
    # 10a. Concurrent index creation & drop & reindex (18 safe)
    for tbl, col, idx in [
        ("orders", "region", "idx_orders_region_safe"),
        ("orders", "currency", "idx_orders_currency_safe"),
        ("orders", "paid_at", "idx_orders_paid_at_safe"),
        ("users", "username", "idx_users_username_safe"),
        ("users", "tier", "idx_users_tier_safe"),
        ("order_items", "sku", "idx_order_items_sku_safe"),
        ("payments", "status", "idx_payments_status_safe"),
        ("payments", "processed_at", "idx_payments_processed_safe"),
        ("audit_logs", "actor_id", "idx_audit_logs_actor_safe"),
        ("products", "active", "idx_products_active_safe"),
    ]:
        add(
            f"safe_cic_{tbl}_{col}",
            "safe_controls",
            "safe",
            f"Safe CREATE INDEX CONCURRENTLY on {tbl} ({col}) with lock_timeout and statement_timeout.",
            f"SET lock_timeout = '2s';\nSET statement_timeout = '5min';\nCREATE INDEX CONCURRENTLY {idx} ON {tbl} ({col});",
        )

    for idx in [
        "idx_orders_user_id",
        "idx_users_org_id",
        "idx_payments_provider",
        "idx_order_items_order_id",
    ]:
        add(
            f"safe_dic_{idx}",
            "safe_controls",
            "safe",
            f"Safe DROP INDEX CONCURRENTLY IF EXISTS {idx} with lock_timeout.",
            f"SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nDROP INDEX CONCURRENTLY IF EXISTS {idx};",
        )

    for idx in [
        "idx_orders_user_id",
        "idx_users_org_id",
        "idx_payments_provider",
        "idx_orders_status_created",
    ]:
        add(
            f"safe_reindex_concurrently_{idx}",
            "safe_controls",
            "safe",
            f"Safe REINDEX INDEX CONCURRENTLY {idx} with timeouts.",
            f"SET lock_timeout = '2s';\nSET statement_timeout = '5min';\nREINDEX INDEX CONCURRENTLY {idx};",
        )

    # 10b. Safe ADD COLUMN (nullable or constant default on PG 11+) (18 safe)
    for tbl, col, typedef in [
        ("orders", "promo_code", "text"),
        ("orders", "gift_wrap", "boolean NOT NULL DEFAULT false"),
        ("orders", "priority_level", "integer NOT NULL DEFAULT 0"),
        ("orders", "discount_code", "text NOT NULL DEFAULT ''"),
        ("users", "locale", "text NOT NULL DEFAULT 'en'"),
        ("users", "marketing_opt_in", "boolean NOT NULL DEFAULT false"),
        ("users", "referral_code", "text"),
        ("users", "avatar_url", "text"),
        ("payments", "receipt_url", "text"),
        ("payments", "settled", "boolean NOT NULL DEFAULT false"),
        ("payments", "fee_cents", "bigint NOT NULL DEFAULT 0"),
        ("order_items", "warehouse_code", "text NOT NULL DEFAULT 'main'"),
        ("order_items", "tax_rate_bps", "integer NOT NULL DEFAULT 0"),
        ("products", "weight_grams", "integer NOT NULL DEFAULT 0"),
        ("products", "description", "text"),
        ("sessions", "ip_address", "text"),
        ("organizations", "billing_email", "text"),
        ("audit_logs", "request_id", "text"),
    ]:
        add(
            f"safe_add_col_{tbl}_{col}",
            "safe_controls",
            "safe",
            f"Safe metadata-only ADD COLUMN {tbl}.{col} with bounded timeouts.",
            f"SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE {tbl} ADD COLUMN IF NOT EXISTS {col} {typedef};",
        )

    # 10c. Safe NOT VALID constraints & separate VALIDATE CONSTRAINT (12 safe)
    for slug, desc, sql in [
        ("safe_check_not_valid_orders", "Safe ADD CONSTRAINT CHECK NOT VALID on orders.", "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE orders ADD CONSTRAINT chk_orders_total_safe CHECK (total_cents >= 0) NOT VALID;"),
        ("safe_check_not_valid_users", "Safe ADD CONSTRAINT CHECK NOT VALID on users.", "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE users ADD CONSTRAINT chk_users_tier_safe CHECK (tier > 0) NOT VALID;"),
        ("safe_check_not_valid_payments", "Safe ADD CONSTRAINT CHECK NOT VALID on payments.", "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE payments ADD CONSTRAINT chk_payments_amt_safe CHECK (amount_cents >= 0) NOT VALID;"),
        ("safe_check_not_valid_items", "Safe ADD CONSTRAINT CHECK NOT VALID on order_items.", "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE order_items ADD CONSTRAINT chk_items_qty_safe CHECK (qty > 0) NOT VALID;"),
        ("safe_check_not_valid_products", "Safe ADD CONSTRAINT CHECK NOT VALID on products.", "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE products ADD CONSTRAINT chk_products_price_safe CHECK (price >= 0) NOT VALID;"),
        ("safe_fk_not_valid_audit", "Safe ADD FOREIGN KEY NOT VALID on audit_logs.", "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE audit_logs ADD CONSTRAINT fk_audit_actor_safe FOREIGN KEY (actor_id) REFERENCES users (id) NOT VALID;"),
        ("safe_fk_not_valid_events", "Safe ADD FOREIGN KEY NOT VALID on events.", "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE events ADD CONSTRAINT fk_events_user_safe FOREIGN KEY (user_id) REFERENCES users (id) NOT VALID;"),
        ("safe_set_default_orders", "Safe ALTER COLUMN SET DEFAULT (metadata-only, no table rewrite).", "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE orders ALTER COLUMN status SET DEFAULT 'pending';"),
        ("safe_drop_default_orders", "Safe ALTER COLUMN DROP DEFAULT (metadata-only).", "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE orders ALTER COLUMN shipping_region DROP DEFAULT;"),
        ("safe_drop_not_null_orders", "Safe ALTER COLUMN DROP NOT NULL (metadata-only).", "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE orders ALTER COLUMN shipping_region DROP NOT NULL;"),
        ("safe_widen_varchar_orders", "Safe widening varchar(3) -> text is metadata-only in PostgreSQL.", "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE orders ALTER COLUMN currency TYPE text;"),
        ("safe_set_statistics_orders", "Safe ALTER COLUMN SET STATISTICS (SHARE UPDATE EXCLUSIVE only).", "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE orders ALTER COLUMN status SET STATISTICS 500;"),
    ]:
        add(slug, "safe_controls", "safe", desc, sql)

    # 10d. Safe CREATE TABLE (brand new tables with best-practice types & PKs) (12 safe)
    for tbl, cols in [
        ("notifications", "id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, user_id bigint NOT NULL, body text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()"),
        ("api_keys", "id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, org_id bigint NOT NULL, key_hash text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()"),
        ("webhooks", "id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, org_id bigint NOT NULL, target_url text NOT NULL, enabled boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now()"),
        ("invoices", "id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, order_id bigint NOT NULL, total_cents bigint NOT NULL, issued_at timestamptz NOT NULL DEFAULT now()"),
        ("shipments", "id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, order_id bigint NOT NULL, carrier text NOT NULL, tracking_code text, shipped_at timestamptz"),
        ("refunds", "id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, payment_id bigint NOT NULL, amount_cents bigint NOT NULL, reason text, created_at timestamptz NOT NULL DEFAULT now()"),
        ("coupons", "id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, code text NOT NULL, discount_bps integer NOT NULL DEFAULT 0, expires_at timestamptz"),
        ("carts", "id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, user_id bigint NOT NULL, updated_at timestamptz NOT NULL DEFAULT now()"),
        ("cart_items", "id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, cart_id bigint NOT NULL, sku text NOT NULL, qty integer NOT NULL DEFAULT 1"),
        ("support_tickets", "id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, user_id bigint NOT NULL, subject text NOT NULL, status text NOT NULL DEFAULT 'open', created_at timestamptz NOT NULL DEFAULT now()"),
        ("saved_searches", "id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, user_id bigint NOT NULL, query_text text NOT NULL, filters jsonb NOT NULL DEFAULT '{}'::jsonb"),
        ("export_jobs", "id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, org_id bigint NOT NULL, status text NOT NULL DEFAULT 'queued', requested_at timestamptz NOT NULL DEFAULT now()"),
    ]:
        add(
            f"safe_create_table_{tbl}",
            "safe_controls",
            "safe",
            f"Safe CREATE TABLE IF NOT EXISTS {tbl} with identity PK and timestamptz.",
            f"SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nCREATE TABLE IF NOT EXISTS {tbl} (\n  {cols}\n);",
        )

    # 10e. Safe views, functions, policies, comments, maintenance, partitions, small tables (30 safe)
    for slug, desc, sql in [
        ("safe_refresh_matview_concurrently", "Safe REFRESH MATERIALIZED VIEW CONCURRENTLY.", "SET lock_timeout = '2s';\nSET statement_timeout = '5min';\nREFRESH MATERIALIZED VIEW CONCURRENTLY order_summary_mv;"),
        ("safe_create_matview_no_data", "Safe CREATE MATERIALIZED VIEW ... WITH NO DATA.", "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nCREATE MATERIALIZED VIEW IF NOT EXISTS daily_revenue_mv AS SELECT region, sum(total_cents) AS rev FROM orders GROUP BY region WITH NO DATA;"),
        ("safe_create_view_security_invoker", "Safe CREATE OR REPLACE VIEW with security_invoker = true.", "CREATE OR REPLACE VIEW recent_orders_view WITH (security_invoker = true) AS SELECT id, user_id, status, total_cents FROM orders WHERE status = 'paid';"),
        ("safe_create_function_invoker", "Safe pure SQL STABLE function.", "CREATE OR REPLACE FUNCTION calc_net_cents(gross bigint, discount bigint) RETURNS bigint LANGUAGE sql IMMUTABLE AS $$ SELECT GREATEST(gross - discount, 0); $$;"),
        ("safe_create_function_sec_definer_sp", "Safe SECURITY DEFINER function with explicit SET search_path.", "CREATE OR REPLACE FUNCTION count_org_users(p_org_id bigint) RETURNS bigint LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$ SELECT count(*) FROM public.users WHERE org_id = p_org_id; $$;"),
        ("safe_grant_select_readonly", "Safe least-privilege GRANT SELECT to app_readonly.", "GRANT SELECT ON TABLE products TO app_readonly;"),
        ("safe_grant_select_orders_readonly", "Safe least-privilege GRANT SELECT on orders to app_readonly.", "GRANT SELECT ON TABLE orders TO app_readonly;"),
        ("safe_grant_insert_audit_writer", "Safe least-privilege GRANT INSERT on audit_logs to app_writer.", "GRANT INSERT ON TABLE audit_logs TO app_writer;"),
        ("safe_create_policy_tenant_secrets", "Safe CREATE POLICY on RLS-enabled table.", "CREATE POLICY tenant_secrets_ro ON tenant_secrets FOR SELECT TO app_readonly USING (org_id = current_setting('app.org_id', true)::bigint);"),
        ("safe_comment_table_orders", "Safe COMMENT ON TABLE.", "COMMENT ON TABLE orders IS 'Customer order headers';"),
        ("safe_comment_column_users", "Safe COMMENT ON COLUMN.", "COMMENT ON COLUMN users.tier IS 'Subscription tier 1-4';"),
        ("safe_comment_index_orders", "Safe COMMENT ON INDEX.", "COMMENT ON INDEX idx_orders_user_id IS 'Supports user order lookups';"),
        ("safe_analyze_orders", "Safe ANALYZE orders.", "ANALYZE orders;"),
        ("safe_analyze_users", "Safe ANALYZE users.", "ANALYZE users;"),
        ("safe_analyze_payments", "Safe ANALYZE payments.", "ANALYZE payments;"),
        ("safe_detach_partition_concurrently", "Safe DETACH PARTITION CONCURRENTLY outside transaction.", "SET lock_timeout = '2s';\nSET statement_timeout = '5min';\nALTER TABLE events DETACH PARTITION events_2025 CONCURRENTLY;"),
        ("safe_create_index_on_only_parent", "Safe CREATE INDEX ON ONLY partitioned parent table.", "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nCREATE INDEX idx_events_user_only ON ONLY events (user_id);"),
        ("safe_create_new_partition_empty", "Safe creation of new future partition table.", "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nCREATE TABLE IF NOT EXISTS events_2028 PARTITION OF events FOR VALUES FROM ('2028-01-01 00:00:00+00') TO ('2029-01-01 00:00:00+00');"),
        ("safe_batched_update_orders_pk", "Safe bounded PK-range UPDATE on orders.", "SET statement_timeout = '30s';\nUPDATE orders SET note = 'reviewed' WHERE id BETWEEN 1 AND 1000;"),
        ("safe_batched_update_users_pk", "Safe bounded PK-range UPDATE on users.", "SET statement_timeout = '30s';\nUPDATE users SET tier = 2 WHERE id BETWEEN 1 AND 500;"),
        ("safe_batched_delete_sessions_pk", "Safe bounded PK-range DELETE on sessions.", "SET statement_timeout = '30s';\nDELETE FROM sessions WHERE id BETWEEN 1 AND 500;"),
        ("safe_insert_feature_flag", "Safe idempotent INSERT into tiny feature_flags table.", "INSERT INTO feature_flags (key, enabled, rollout_pct) VALUES ('new_checkout', true, 10) ON CONFLICT (key) DO NOTHING;"),
        ("safe_update_feature_flag_pk", "Safe PK-scoped UPDATE on tiny feature_flags table.", "UPDATE feature_flags SET enabled = true WHERE key = 'flag_1';"),
        ("safe_create_schema_analytics", "Safe CREATE SCHEMA IF NOT EXISTS.", "CREATE SCHEMA IF NOT EXISTS analytics;"),
        ("safe_create_enum_shipping", "Safe CREATE TYPE ENUM.", "CREATE TYPE shipping_tier_enum AS ENUM ('standard', 'express', 'overnight');"),
        ("safe_alter_enum_add_value", "Safe ALTER TYPE ADD VALUE outside transaction.", "ALTER TYPE order_status_enum ADD VALUE IF NOT EXISTS 'refunded';"),
        ("safe_create_sequence_batch", "Safe CREATE SEQUENCE IF NOT EXISTS.", "CREATE SEQUENCE IF NOT EXISTS batch_job_seq START 1;"),
        ("safe_autovacuum_tune_orders", "Safe autovacuum tuning on hot orders (keeps autovacuum enabled).", "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE orders SET (autovacuum_vacuum_scale_factor = 0.02);"),
        ("safe_fillfactor_orders", "Safe fillfactor tuning for HOT updates on orders.", "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nALTER TABLE orders SET (fillfactor = 85);"),
        ("safe_gin_jsonb_path_ops_concurrent", "Safe concurrent GIN index with jsonb_path_ops on users.metadata.", "SET lock_timeout = '2s';\nSET statement_timeout = '5min';\nCREATE INDEX CONCURRENTLY idx_users_meta_path_ops ON users USING gin (metadata jsonb_path_ops);"),
    ]:
        add(slug, "safe_controls", "safe", desc, sql)

    return cases


def main() -> None:
    cases = build_cases()
    seen_ids: set[str] = set()
    seen_sql: set[str] = set()
    for c in cases:
        if c.id in seen_ids:
            raise ValueError(f"Duplicate benchmark case id: {c.id}")
        seen_ids.add(c.id)
        norm_sql = " ".join(c.sql.split())
        if norm_sql in seen_sql:
            raise ValueError(f"Duplicate benchmark case SQL in {c.id}: {norm_sql}")
        seen_sql.add(norm_sql)
    if CASES_DIR.exists():
        shutil.rmtree(CASES_DIR)
    CASES_DIR.mkdir(parents=True, exist_ok=True)

    manifest = []
    for idx, c in enumerate(cases, start=1):
        fname = f"{idx:03d}_{c.id}.sql"
        c.file = f"cases/{fname}"
        (CASES_DIR / fname).write_text(c.sql, encoding="utf-8")
        entry = asdict(c)
        del entry["sql"]
        manifest.append(entry)

    (CASES_DIR / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n",
        encoding="utf-8",
    )

    unsafe_n = sum(1 for c in cases if c.expected == "unsafe")
    safe_n = sum(1 for c in cases if c.expected == "safe")
    by_pg = {v: sum(1 for c in cases if c.min_pg <= v) for v in (15, 18, 19)}
    print(f"Generated {len(cases)} benchmark cases ({unsafe_n} unsafe, {safe_n} safe)")
    print(f"Applicable cases per PG version: {by_pg}")


if __name__ == "__main__":
    main()
