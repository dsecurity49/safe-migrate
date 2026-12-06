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
    -> Namespace-resolved Mutations (src/_internal/analysis/resolver/)
    -> Transactional State & DependencyGraph (src/_internal/analysis/state/, src/_internal/model/)
    -> Safety Rules & Reporters (src/_internal/rules/, src/_internal/report/)
```

| Path | Responsibility |
| --- | --- |
| `src/_internal/ast/visitor/` | Extracts typed facts from pinned Squawk AST nodes, organized by SQL domain. |
| `src/_internal/analysis/expr_visitor.rs` | Converts Squawk `ast::Expr` nodes into `ExprIr` for column reference extraction, literal evaluation, and column-rename rewriting. |
| `src/_internal/analysis/facts.rs` | Defines raw AST-derived `StatementFact` variants before `search_path` resolution. |
| `src/_internal/analysis/mutations.rs` | Defines schema-resolved `StateMutation` variants consumed by the state simulator and rules. |
| `src/_internal/analysis/resolver/` | Resolves `QualifiedName`s against the effective `search_path` (`pg_temp`, `pg_catalog`, user schemas) into canonical `ObjectId` mutations. |
| `src/_internal/analysis/state/` | Applies mutations to `AnalysisState` with statement/savepoint/transaction undo journals (`apply.rs`, `pre_state.rs`, `snapshots.rs`, `rollback.rs`, and domain `apply_*` modules). |
| `src/_internal/analysis/graph.rs` | Tracks typed `DependencyEdge`s (`ForeignKey`, `ViewDependency`, `ViewUsesRoutine`, `RoutineUsesRoutine`, `RoutineUsesRelation`, `IndexOnRelation`, `PartitionOf`, etc.) with incremental index lookups and delta rollback. |
| `src/_internal/model/` | In-memory catalog models for relations, columns, constraints, indexes, sequences, types, routines, roles, extensions, and replication. |
| `src/_internal/db/cache/` | Versioned `DbCacheVersioned` baseline cache format, encryption envelope, and semantic validator (`validate.rs`). |
| `src/_internal/sync/` | Read-only PostgreSQL 14–18 catalog loaders and atomic cache writer. |
| `src/_internal/rules/` | Safety rules, lock-mode predictor (`locks.rs`), and rule registry (`registry.rs`). |
| `src/_internal/engine/` | Orchestrates statement analysis, forward/down reversibility pairing, and pre-state footprint checks. |
| `src/api.rs`, `src/api/` | Public Rust library API (`Config`, `Baseline`, `Outcome`). |

Every source and test file begins with a `//!` module doc comment summarizing the domain behavior it owns (`head -n 1 src/_internal/**/*.rs tests/**/*.rs`).

## Checklists for common changes

### Adding a rule

Touch these locations in order:

1. **`src/_internal/rules/`**: implement `Rule` (`id`, `description`, `evaluate`) in the matching domain module. Read only `StatementContext` (`mutation`, `mutation_result`, `state`, `pre_state`, `config`, `pg_version`); never mutate state inside a rule, and handle `MutationResult::Applied`, `NoOp`, `NotExecuted`, and `Unresolved` explicitly.
2. **`src/_internal/rules/registry.rs`**: register the rule in `RuleRegistry::new` and add its static `RuleMetadata` entry.
3. **`docs/CONTRACT.md`**: document the rule ID, severity, trigger condition, and suppression behavior if user-visible.
4. **`tests/rule_evaluation/`**: add positive, negative, `IF EXISTS` / `IF NOT EXISTS` no-op, and `-- safe-migrate: allow` directive tests.

### Adding a statement

Touch these stages in order:

1. **`src/_internal/ast/visitor/`**: match the pinned Squawk `ast::Stmt` node and extract syntactic fields.
2. **`src/_internal/analysis/facts.rs`**: add or extend the raw `StatementFact` variant (and update `tests/grammar_action_lists.rs` if statement classification changes).
3. **`src/_internal/analysis/mutations.rs`**: add or extend the schema-resolved `StateMutation` variant.
4. **`src/_internal/analysis/resolver/`**: resolve `QualifiedName`s against `search_path` (`pg_temp`, `pg_catalog`, user schemas) into canonical `ObjectId`s.
5. **`src/_internal/model/`**, **`src/_internal/db/cache/`**, and **`src/_internal/sync/`** (only when new catalog state is needed): add fields to the in-memory model, versioned cache extension, `src/_internal/db/cache/validate.rs`, `src/_internal/analysis/state/hydrate.rs`, and the matching catalog loader.
6. **`src/_internal/analysis/state/snapshots.rs`** and **`src/_internal/analysis/state/rollback.rs`**: snapshot every mutated overlay or field before mutation and restore it on statement undo, `ROLLBACK TO SAVEPOINT`, and `ROLLBACK`.
7. **`src/_internal/analysis/state/pre_state.rs`** and **`src/_internal/engine/pre_state_footprint.rs`**: capture any pre-statement state that rules or lock predictions read.
8. **`src/_internal/analysis/state/apply.rs`** (and the domain `apply_*` module): validate catalog preconditions, record snapshots, apply the state transition and dependency graph edges, and return `MutationResult::Applied`, `NoOp`, `NotExecuted`, or `Unresolved`.
9. **`src/_internal/rules/locks.rs`** (and any affected domain rules in `src/_internal/rules/`): model the PostgreSQL lock mode and safety findings for the new mutation.
10. **`tests/state_mutation/`** and **`tests/live_differential_harness/`**: add offline state-transition tests (apply, no-op, conflict, rename, drop, cascade, rollback) and live differential scenarios.

## Where do tests go?

Inspect `head -n 1 tests/*.rs tests/state_mutation/*.rs tests/rule_evaluation/*.rs` to see each file's `//!` behavioral scope.

| Suite location | What belongs here |
| --- | --- |
| `src/_internal/ast/visitor_tests/` | Unit tests for Squawk AST to `StatementFact` extraction and `ExprIr` volatility/dependency parsing. |
| `tests/state_mutation/` | Offline catalog state transitions, conflicts, cascades, and rollback, grouped by SQL domain (tables/constraints, partitions, indexes, views, routines, types, roles, sequences, triggers/policies, extensions, replication/scope). |
| `tests/rule_evaluation/` | Focused rule diagnostic, threshold, and `-- safe-migrate: allow` suppression tests. |
| `tests/` (top-level suites) | Cross-cutting behavioral suites (cascade closures, transaction/savepoint lifecycle, multi-file chains, lock predictions, reversibility, CLI/API contracts, grammar coverage, and property invariants). |
| `tests/live_differential_harness/` and `tests/live_*.rs` | `#[ignore]` live PostgreSQL 14–18 differential, catalog-sync, lock-mode, and encryption integration tests. |
| `live_tests/` | Offline end-to-end SQL fixtures verified against `live_tests/.safe-migrate.cache`. |

## Build and test commands

### Which tests need a database?

- **No database required (runs completely offline):**
  - `cargo test --locked` runs all 1,600+ unit, state-mutation, rule-evaluation, CLI, public API, grammar, and property tests. Live database tests are marked `#[ignore]` and skipped automatically.
  - `(cd live_tests && ./run.sh)` runs the end-to-end SQL fixture suite offline against the committed frozen cache (`live_tests/.safe-migrate.cache`).
  - `sh scripts/test-action-contract`, `sh scripts/test-install-dry-run`, and `scripts/fuzz` run completely offline.
- **Local PostgreSQL 14–18 required (`#[ignore]` tests):**
  - `scripts/live-differential`, `scripts/live-catalog-sync`, `scripts/live-catalog-differential`, `scripts/live-auto-sync`, `scripts/live-cache-encryption`, and `cargo test --locked -- --ignored` connect to `DATABASE_URL` and execute DDL against a disposable local PostgreSQL instance.
- **Local PostgreSQL 18 required (frozen cache regeneration only):**
  - Rebuilding `live_tests/.safe-migrate.cache` requires PostgreSQL 18 so every version-gated catalog column (`pg_attribute.attgenerated`, virtual generated columns, `pg_constraint` not-null constraints, role grantor provenance) is populated in the frozen fixture.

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

When baseline fixtures or cache extensions change, rebuild the frozen cache from
a clean local PostgreSQL 18 `safe_migrate` database:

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
  one concept or workflow together; split only when responsibilities differ.
  Never create continuation files (`finish.rs`, `*_more.rs`, `*_advanced.rs`).
  Name modules and tests for the behavior they own, never `misc`, `aux`,
  `support`, or after a PR, batch, audit or release. Cache-format versions
  (`V12_2`) are domain names and allowed.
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
