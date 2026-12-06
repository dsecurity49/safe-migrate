# Contributing to safe-migrate

Before opening an issue or pull request, search
[existing issues](https://github.com/dsecurity49/safe-migrate/issues). For bug
reports, include minimal SQL, expected vs. actual output, safe-migrate version,
PostgreSQL version (14–18), and whether a baseline cache was used (with
credentials removed).

## Architecture and module map

safe-migrate is a deterministic five-stage pipeline:

```text
SQL -> Squawk 2.72.0 AST (src/_internal/ast/visitor/)
    -> Typed StatementFacts (src/_internal/analysis/facts.rs)
    -> Namespace-resolved Mutations (src/_internal/analysis/resolver.rs, src/_internal/analysis/resolver/)
    -> Transactional State & DependencyGraph (src/_internal/analysis/state/, src/_internal/model/)
    -> Safety Rules & Reporters (src/_internal/rules/, src/_internal/report/)
```

| Path | Responsibility |
| --- | --- |
| `src/_internal/ast/visitor/` | Extracts typed facts from pinned Squawk AST nodes (`mod.rs`, `tables.rs`, `alter_table.rs`, `views.rs`, `indexes.rs`, `routines.rs`, `types.rs`, `publications.rs`, `roles.rs`, `grants.rs`, `schemas.rs`, `sequences.rs`, `extensions.rs`, `triggers_policies.rs`, `settings.rs`, `transactions.rs`, `databases.rs`, `dml.rs`, `names.rs`). |
| `src/_internal/analysis/expr_visitor.rs` | Converts Squawk `ast::Expr` nodes into `ExprIr` for column reference extraction, literal evaluation, and column-rename rewriting. |
| `src/_internal/analysis/facts.rs` | Defines raw AST-derived `StatementFact` variants before `search_path` resolution. |
| `src/_internal/analysis/mutations.rs` | Defines schema-resolved `StateMutation` variants consumed by the state simulator and rules. |
| `src/_internal/analysis/resolver/` | Resolves `QualifiedName`s against the effective `search_path` (`pg_temp`, `pg_catalog`, user schemas) into canonical `ObjectId` mutations (`relation.rs`, `routine.rs`, `types.rs`, `views.rs`, `sequence.rs`, `schema.rs`, `security.rs`, `extension.rs`, `replication.rs`, `triggers_policies.rs`, `session.rs`). |
| `src/_internal/analysis/state/` | Applies mutations to `AnalysisState` with statement/savepoint/transaction undo journals (`apply.rs`, `apply_relation/`, `apply_routine/`, `apply_type/`, `apply_view.rs`, `apply_index.rs`, `apply_extension.rs`, `apply_role.rs`, `apply_schema.rs`, `apply_sequence.rs`, `apply_policy_trigger.rs`, `apply_replication.rs`, `apply_statistics.rs`, `apply_cast.rs`, `apply_settings.rs`, `apply_transaction.rs`, `apply_dml.rs`, `pre_state.rs`, `snapshots.rs`, `rollback.rs`). |
| `src/_internal/analysis/graph.rs` | Tracks typed `DependencyEdge`s (`ForeignKey`, `ViewDependency`, `ViewUsesRoutine`, `RoutineUsesRoutine`, `RoutineUsesRelation`, `IndexOnRelation`, `PartitionOf`, etc.) with incremental index lookups and delta rollback. |
| `src/_internal/db/cache/` | Versioned `SMCACHE12` cache (`DbCacheVersioned::V12` for `12.0`, `DbCacheVersioned::V12_1(Box<DbCache>, CacheExtensionV12_1)` for `12.1`, `DbCacheVersioned::V12_2(Box<DbCache>, CacheExtensionV12_1, CacheExtensionV12_2)` for `12.2`) and semantic validator (`validate.rs`). |
| `src/_internal/sync/` | Read-only PostgreSQL 14–18 catalog loaders (`load_relations.rs`, `load_indexes.rs`, `load_constraints.rs`, `load_types.rs`, `load_routines.rs`, `load_dependencies.rs`, `load_roles.rs`, `load_namespaces.rs`, `load_extensions.rs`, `load_replication.rs`, `populate.rs`, `writer.rs`). |
| `src/_internal/rules/` | Primary safety rules and lock-mode predictor (`registry.rs`, `locks.rs`, `destructive.rs`, `constraints.rs`, `indexes.rs`, `partitions.rs`, `views.rs`, `functions.rs`, `triggers.rs`, `policies.rs`, `security.rs`, `dml.rs`, `transactions.rs`, `timeouts.rs`, `idempotency.rs`, `drift.rs`, `conflict.rs`, `expressions.rs`, `opaque.rs`). |
| `src/_internal/engine/` | Orchestrates statement analysis, forward/down reversibility pairing, and pre-state footprint checks (`engine.rs`, `pre_state_footprint.rs`). |
| `src/api.rs`, `src/api/` | Public Rust library API (`Config`, `Baseline`, `Outcome`). |
| `tests/` | Unit, state-mutation (`tests/state_mutation/`), rule-evaluation (`tests/rule_evaluation/`), CLI, and live differential harnesses (`tests/live_differential_harness/`). |
| `live_tests/` | End-to-end SQL fixtures, `differential_baseline.sql`, `differential_manifest.json`, and the frozen V12.2 `.safe-migrate.cache`. |

## Checklists for common changes

### Adding a rule

Touch these files in order:

1. **`src/_internal/rules/<domain>.rs`** (or a new domain module mounted in `src/_internal/rules/mod.rs`): implement `Rule` (`id`, `description`, `evaluate`). Read only `StatementContext` (`mutation`, `mutation_result`, `state`, `pre_state`, `config`, `pg_version`); never mutate state inside a rule, and handle `MutationResult::Applied`, `NoOp`, `NotExecuted`, and `Unresolved` explicitly.
2. **`src/_internal/rules/registry.rs`**: register the rule in `RuleRegistry::new` and add its static metadata entry (`RuleMetadata` with ID, severity, category, and remediation summary).
3. **`docs/CONTRACT.md`**: document the rule ID, severity, trigger condition, and suppression behavior if user-visible.
4. **`tests/rule_evaluation/`** (or the matching domain rule test file in `tests/`): add positive, negative, `IF EXISTS` / `IF NOT EXISTS` no-op, and `-- safe-migrate: allow` directive tests.

### Adding a statement

Touch these files in order:

1. **`src/_internal/ast/visitor/<domain>.rs`** and **`src/_internal/ast/visitor/mod.rs`**: match the pinned Squawk `ast::Stmt` node and extract syntactic fields.
2. **`src/_internal/analysis/facts.rs`**: add or extend the raw `StatementFact` variant (and update `tests/grammar_action_lists.rs` if statement classification changes).
3. **`src/_internal/analysis/mutations.rs`**: add or extend the schema-resolved `StateMutation` variant.
4. **`src/_internal/analysis/resolver/<domain>.rs`** and **`src/_internal/analysis/resolver.rs`**: resolve `QualifiedName`s against `search_path` (`pg_temp`, `pg_catalog`, user schemas) into canonical `ObjectId`s.
5. **`src/_internal/model/<domain>.rs`** and **`src/_internal/db/cache/`** (only when new catalog state is needed): add fields to the in-memory model, `DbCache` / `CacheExtensionV12_2`, `src/_internal/db/cache/validate.rs`, `src/_internal/analysis/state/hydrate.rs`, and `src/_internal/sync/load_<domain>.rs`.
6. **`src/_internal/analysis/state/snapshots.rs`** and **`src/_internal/analysis/state/rollback.rs`**: ensure every mutated overlay or field is snapshotted before mutation and restored on statement undo, `ROLLBACK TO SAVEPOINT`, and `ROLLBACK`.
7. **`src/_internal/analysis/state/pre_state.rs`**: capture any pre-statement state that rules or lock predictions need before the mutation runs.
8. **`src/_internal/analysis/state/apply_<domain>.rs`** and **`src/_internal/analysis/state/apply.rs`**: validate catalog preconditions, record snapshots, apply the state transition and dependency graph edges, and return `MutationResult::Applied`, `NoOp`, `NotExecuted`, or `Unresolved`.
9. **`src/_internal/rules/locks.rs`** (and any affected domain rules in `src/_internal/rules/` + `src/_internal/engine/pre_state_footprint.rs`): model the PostgreSQL lock mode and safety findings for the new mutation.
10. **`tests/state_mutation/<domain>.rs`** and **`tests/live_differential_harness/`**: add offline state-transition tests (apply, no-op, conflict, rename, drop, cascade, rollback) and live differential scenarios.

## Where do tests go?

| Test file or directory | What belongs here |
| --- | --- |
| `tests/state_mutation/tables_constraints.rs` | `CREATE TABLE`, `ALTER TABLE`, columns, defaults, `CHECK` / `UNIQUE` / `PRIMARY KEY` / `FOREIGN KEY` / `EXCLUDE` constraints, and table options. |
| `tests/state_mutation/partitions.rs` | Partitioned tables, `PARTITION OF`, `ATTACH PARTITION`, `DETACH PARTITION` (including `CONCURRENTLY` and `FINALIZE`), and partition bound/constraint synthesis. |
| `tests/state_mutation/identity.rs` | `GENERATED ... AS IDENTITY`, `SERIAL`, and identity sequence inheritance across partitions. |
| `tests/state_mutation/indexes.rs` | `CREATE INDEX`, `DROP INDEX`, `ALTER INDEX`, `REINDEX`, `CLUSTER`, and replica identity index eligibility. |
| `tests/state_mutation/views.rs` | `CREATE VIEW`, `CREATE MATERIALIZED VIEW`, `ALTER VIEW`, `REFRESH MATERIALIZED VIEW`, and view column/dependency tracking. |
| `tests/state_mutation/routines.rs` | Functions, procedures, aggregates, `ALTER FUNCTION` / `PROCEDURE` / `AGGREGATE`, and routine-body dependency edges. |
| `tests/state_mutation/types.rs`, `tests/state_mutation/composites_and_ranges.rs` | Domains, enums, base types, composite types, range/multirange types, and custom casts. |
| `tests/state_mutation/roles.rs` | `CREATE` / `ALTER` / `DROP ROLE`, role memberships, `SET ROLE`, `GRANT` / `REVOKE`, and default privileges. |
| `tests/state_mutation/sequences.rs`, `tests/schema_sequence_state.rs` | Sequences, sequence ownership (`OWNED BY`), and schema lifecycle (`CREATE` / `ALTER` / `DROP` / `RENAME SCHEMA`). |
| `tests/state_mutation/triggers_policies.rs` | Triggers, event triggers, row-level security policies, access methods, tablespaces, and `ALTER SYSTEM`. |
| `tests/state_mutation/extension.rs` | `CREATE` / `ALTER` / `DROP EXTENSION`, extension member ownership, and drop-protection guards. |
| `tests/state_mutation/statement_semantics.rs`, `tests/state_mutation/scope_evidence.rs` | Publications, subscriptions, extended statistics, `RULE`s, `LOCK TABLE`, `COMMENT`, `SECURITY LABEL`, and scoped baseline evidence taints. |
| `tests/cascade_and_alter_table_semantics.rs` | Cross-object `DROP ... CASCADE` closures (views, routines, types, domains, generated columns) and multi-step `ALTER TABLE` interaction semantics. |
| `tests/baseline_stats_and_cascade_guards.rs` | Unanalyzed (`reltuples = -1`) vs. analyzed-empty (`0`) baseline table stats, cache hydration guards, and cascade edge cases. |
| `tests/directives_and_column_conflict_guards.rs` | Inline `-- safe-migrate: allow` directive scoping and column/constraint conflict detection. |
| `tests/aborted_transaction_and_not_null_check_guards.rs` | Aborted transaction block handling and `CHECK` constraint coverage for `SET NOT NULL`. |
| `tests/rule_evaluation/` | Focused unit tests for individual rules (`relation_rules.rs`, `view_rules.rs`, `object_rules.rs`). |
| `tests/destructive_rules.rs`, `tests/lock_predictions.rs`, `tests/timeout_settings.rs`, `tests/reversibility.rs` | End-to-end rule suites for destructive DDL/DML, lock-mode prediction, timeout settings, and forward/down reversibility. |
| `tests/transaction_lifecycle.rs`, `tests/chain_execution.rs`, `tests/state_machine_guards.rs`, `tests/invariant_sequences.rs` | Transaction/savepoint rollback, multi-file migration chains, state-machine invariants, and property-style sequence tests. |
| `tests/resolver_namespaces.rs`, `tests/expression_parsing.rs`, `tests/evidence_outcome.rs` | `search_path` / `pg_temp` resolution, `ExprIr` parsing, and `Outcome` / confidence / exit-code contracts. |
| `tests/cli_tests.rs`, `tests/api_facade.rs`, `tests/grammar_action_lists.rs`, `tests/test_isolation.rs` | CLI flag/output integration tests, public Rust API facade tests, Squawk grammar coverage checks, and repository hygiene checks. |
| `tests/exhaustive_fuzz.rs`, `tests/performance_scenarios.rs` | Deterministic grammar fuzzer and large-schema performance regression benchmarks. |
| `tests/live_differential_harness/`, `tests/live_catalog_sync.rs`, `tests/live_auto_sync.rs`, `tests/live_cache_encryption.rs`, `tests/live_lock_modes.rs`, `tests/live_parity_oracle_file.rs` | Ignored-by-default live PostgreSQL 14–18 differential and catalog-sync integration tests. |

## Build and test commands

### Which tests need a database?

- **No database required (runs completely offline):**
  - `cargo test --locked` runs all 1,600+ unit, state-mutation, rule-evaluation, CLI, public API, grammar, and property tests. Live database tests are marked `#[ignore]` and skipped automatically.
  - `(cd live_tests && ./run.sh)` runs the 568 end-to-end SQL fixture checks offline against the committed frozen cache (`live_tests/.safe-migrate.cache`).
  - `sh scripts/test-action-contract`, `sh scripts/test-install-dry-run`, and `scripts/fuzz` run completely offline.
- **Local PostgreSQL 14–18 required (`#[ignore]` tests):**
  - `scripts/live-differential`, `scripts/live-catalog-sync`, `scripts/live-catalog-differential`, `scripts/live-auto-sync`, `scripts/live-cache-encryption`, and `cargo test --locked -- --ignored` connect to `DATABASE_URL` and execute DDL against a disposable local PostgreSQL instance.
- **Local PostgreSQL 18 required (frozen cache regeneration only):**
  - Rebuilding `live_tests/.safe-migrate.cache` requires PostgreSQL 18 so every version-gated catalog column (`pg_attribute.attgenerated`, virtual generated columns, `pg_constraint` not-null constraints, role grantor provenance) is populated in the frozen V12.2 fixture.

Always use `--locked`:

```bash
cargo build --locked
cargo test --locked
cargo fmt -- --check
cargo clippy --all-targets --locked -- -D warnings
```

- Internal test modules under `tests/` are compiled into the library test target
  (`cargo test --locked --lib <filter>`), while the public API facade and
  grammar checks run via `cargo test --locked --test api_facade` and
  `cargo test --locked --test grammar_action_lists`.
- Run the offline fixture suite and contract checks:
  ```bash
  (cd live_tests && ./run.sh)
  sh scripts/test-action-contract
  sh scripts/test-install-dry-run
  scripts/fuzz
  ```

### Live PostgreSQL 14–18 differential verification

Live tests require a disposable local database named `safe_migrate` (never point
them at a shared or production database):

```bash
export DATABASE_URL='postgres://postgres@127.0.0.1:5432/safe_migrate'
scripts/live-differential -v
scripts/live-catalog-sync
scripts/live-catalog-differential
scripts/live-auto-sync
scripts/live-cache-encryption
```

### Regenerating `live_tests/.safe-migrate.cache`

When baseline fixtures or cache extensions change, rebuild the frozen V12.2
cache from a clean local PostgreSQL 18 `safe_migrate` database:

```bash
psql "$DATABASE_URL" -f live_tests/differential_baseline.sql
psql "$DATABASE_URL" -c "ANALYZE;"
cargo run --locked -- sync --out live_tests/.safe-migrate.cache
```

Running `ANALYZE;` before `sync` is required so `pg_class.reltuples` records
`0` (analyzed empty) rather than `-1` (unanalyzed unknown) on empty baseline
tables.

## Engineering standards

- **Verify against PostgreSQL and Squawk**: verify catalog and error semantics
  against PostgreSQL 14–18 (and PostgreSQL C source such as `tablecmds.c`,
  `functioncmds.c`, `statscmds.c`, `analyze.c`) and the pinned Squawk `2.72.0`
  grammar before coding.
- **State & undo completeness**: every mutable field on `AnalysisState` must be
  covered by statement undo and transaction/savepoint rollback, and tested for
  apply, no-op, conflict, rename, drop, cascade, and rollback.
- **Rules**: rules must be pure readers of `AnalysisState` and `PreState`,
  explicitly handling `MutationResult::Applied`, `NoOp`, `NotExecuted`, and
  `Unresolved`.
- **Module design**: Group code by domain responsibility, not line count. Keep
  one concept or workflow together; split only when responsibilities differ (for
  example, `src/_internal/analysis/state/apply_routine/aggregate.rs`,
  `src/_internal/analysis/state/apply_type/domain.rs`,
  `src/_internal/analysis/state/apply_relation/alter_table/commit.rs`,
  `tests/state_mutation/composites_and_ranges.rs`). Never create continuation
  files (`finish.rs`, `*_more.rs`, `*_advanced.rs`). Name modules and tests for
  the behavior they own, never `misc`, `aux`, `support`, or after a PR, batch,
  audit or release. Cache-format versions (`V12_2`) are domain names and
  allowed.
- **Size review triggers**: Files: production ≥1,000 lines, tests ≥1,200 lines.
  Functions: ≥500 lines. Above 2,000 lines for a file or 1,000 for a function,
  the PR must say why it stays together. These are review triggers, not split
  targets. Inside a long function, extract private helpers named for the phase
  they implement, in the same module.
- **Comments**: 1–3 lines, only for non-obvious reasoning. No banners and no
  restating code. `///` and `//!` docs state the contract or invariant
  concisely.
- **Commits**: group each complete feature or fix with its tests into one atomic
  commit using a concise single-line imperative subject (`feat: ...`,
  `fix: ...`, `docs: ...`) and no commit body. Update `CHANGELOG.md` and
  `docs/CONTRACT.md` for user-visible changes.
