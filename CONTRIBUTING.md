# Contributing to safe-migrate

Before opening an issue or PR, check [existing issues](https://github.com/dsecurity49/safe-migrate/issues). For bug reports, include minimal SQL, expected vs. actual output, safe-migrate version, PostgreSQL version (14–19), and whether a schema cache was used.

## Architecture

safe-migrate is a five-stage pipeline:

```text
SQL -> Squawk 2.75.0 AST (src/_internal/ast/visitor/)
    -> StatementFacts (src/_internal/analysis/facts.rs)
    -> Resolved Mutations (src/_internal/analysis/resolver/)
    -> Transactional State & DependencyGraph (src/_internal/analysis/state/, src/_internal/model/)
    -> Safety Rules & Reporters (src/_internal/rules/, src/_internal/report/)
```

| Path | Responsibility |
| --- | --- |
| `src/_internal/ast/visitor/` | Extracts typed facts from Squawk AST nodes, grouped by SQL domain. |
| `src/_internal/analysis/expr_visitor.rs` | Converts SQL expressions into `ExprIr` for column refs, volatility, and rename rewrites. |
| `src/_internal/analysis/facts.rs` | Raw AST-derived `StatementFact` variants before `search_path` resolution. |
| `src/_internal/analysis/mutations.rs` | Schema-resolved `Mutation` variants consumed by state and rules. |
| `src/_internal/analysis/resolver/` | Resolves `QualifiedName`s through `search_path` (`pg_temp`, `pg_catalog`, user schemas) into `ObjectId`s. |
| `src/_internal/analysis/state/` | Applies mutations to `AnalysisState` with statement/savepoint/transaction undo (`apply.rs`, `pre_state.rs`, `snapshots.rs`, `rollback.rs`, and domain `apply_*` modules). |
| `src/_internal/analysis/graph.rs` | Dependency graph (`ForeignKey`, `ViewDependency`, `IndexOnRelation`, `PartitionOf`, etc.) with delta rollback. |
| `src/_internal/model/` | In-memory catalog models for relations, constraints, indexes, types, routines, roles, extensions, and replication. |
| `src/_internal/db/cache/` | Versioned `DbCacheVersioned` schema cache, encryption envelope, and validator (`validate.rs`). |
| `src/_internal/sync/` | Read-only PostgreSQL 14–19 catalog loaders and atomic cache writer. |
| `src/_internal/rules/` | Pure safety rules, lock predictor (`locks.rs`), and registry (`registry.rs`). |
| `src/_internal/engine/` | Statement orchestration, reversibility pairing, and pre-state footprint checks. |
| `src/api.rs`, `src/api/` | Public Rust library API (`Config`, `Baseline`, `AnalysisOutcome`). |

New source and test files should start with a `//!` doc comment describing the domain behavior they own.

## Common change checklists

### Adding a rule
1. **`src/_internal/rules/`**: implement `Rule` in the matching domain module. Rules are pure readers of `RuleContext` and must handle `Applied`, `NoOp`, `NotExecuted`, and `Unresolved`.
2. **`src/_internal/rules/registry.rs`**: register the rule and its metadata descriptor.
3. **`tests/rule_evaluation/`**: add positive, negative, `IF EXISTS`/`IF NOT EXISTS` no-op, and `-- safe-migrate: ignore(<id>)` tests.
4. **`live_tests/`**: add a fixture directory (`safe_*.sql` + `[0-9]*.sql`) so the offline fixture suite covers it.

### Adding a statement
1. **`src/_internal/ast/visitor/`** & **`src/_internal/analysis/facts.rs`**: extract AST facts (update `tests/grammar_action_lists.rs` if classification changes).
2. **`src/_internal/analysis/mutations.rs`** & **`src/_internal/analysis/resolver/`**: resolve names into canonical `ObjectId` mutations.
3. **`src/_internal/analysis/state/`**: snapshot mutated state (`snapshots.rs`, `rollback.rs`), capture any rule-read pre-state (`pre_state.rs`, `src/_internal/engine/pre_state_footprint.rs`), and implement the transition in the matching `apply_*` module.
4. **`src/_internal/model/`**, **`src/_internal/db/cache/`**, **`src/_internal/sync/`**: only if new catalog state is required.
5. **`src/_internal/rules/locks.rs`** & **`tests/state_mutation/`**: model lock modes and test apply, no-op, conflict, rename, drop, cascade, and rollback.

## Running tests

Requires **Rust 1.100+** (edition `2024`). Always pass `--locked`:

```bash
cargo fmt -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

### Offline suites (no database needed)
- `cargo test --locked`: runs all 2,150+ unit, state, rule, CLI, API, grammar, and property tests (`#[ignore]` live tests are skipped automatically). Filter internal suites with `cargo test --locked --lib <filter>`, or run `--test api_facade` / `--test grammar_action_lists`.
- `(cd live_tests && ./run.sh)`: runs end-to-end SQL fixtures against the frozen schema cache (`live_tests/.safe-migrate.cache`).
- `sh scripts/test-action-contract`, `sh scripts/test-install-dry-run`, `scripts/fuzz`: Action contract, installer dry-run, and generated migration fuzz corpus.

### Live PostgreSQL 14–19 suites (`#[ignore]`)
Point `DATABASE_URL` at a disposable local `safe_migrate` database (never a shared or production DB):

```bash
export DATABASE_URL='postgres://postgres@127.0.0.1:5432/safe_migrate'
scripts/live-differential -v
scripts/live-catalog-sync
scripts/live-catalog-differential
scripts/live-auto-sync
scripts/live-cache-encryption
scripts/live-connected-subscription
```

Run individual live physical oracles (lock modes, CDC SQLSTATEs, EXPLAIN DML) with `cargo test --locked --lib internal_tests::live_lock_modes -- --ignored` (or `live_cdc_oracle` / `live_dml_oracle`).

### Regenerating `live_tests/.safe-migrate.cache`
Requires local PostgreSQL 19 so every version-gated catalog column is populated:

```bash
psql "$DATABASE_URL" -f live_tests/differential_baseline.sql
psql "$DATABASE_URL" -c "ANALYZE;"
cargo run --locked -- sync --out live_tests/.safe-migrate.cache
```

## Engineering standards

- **Verify against PostgreSQL & Squawk**: check real PostgreSQL 14–19 behavior and the pinned Squawk `2.75.0` grammar before coding.
- **Complete undo**: every mutable field on `AnalysisState` must restore cleanly on statement undo, savepoint rollback, and transaction rollback.
- **Domain naming**: name modules and tests for the behavior they own, never continuation suffixes (`finish.rs`, `*_more.rs`), grab-bags (`misc`, `aux`, `bug_fixes.rs`), or PR/QA/release names (`qa_*`, `pr38_*`, `*_regressions`). Enforced by `tests/test_isolation.rs`.
- **Size triggers**: review files ≥1,000 lines (tests ≥1,200) and functions ≥500 lines; split only along real domain boundaries.
- **Comments**: 1–3 lines only for non-obvious reasoning; no banners or restating code.
- **Commits**: one atomic commit per fix/feature with a single-line imperative subject (`feat: ...`, `fix: ...`, `docs: ...`) and no commit body. Update `CHANGELOG.md` and `docs/CONTRACT.md` for user-visible changes.
