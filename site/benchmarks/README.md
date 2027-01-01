# Open Detection Benchmark Corpus (Planned)

This directory is a scaffold for a planned reproducible PostgreSQL migration safety detection benchmark corpus. The `seed/`, `cases/`, and `scripts/` directories are currently placeholder directories (`.gitkeep` only), and no benchmark page is published on the website yet.

## Planned Layout

- `seed/`: PostgreSQL schema and data seeding SQL for the shared test database (planned).
- `cases/`: Real-world dangerous and safe SQL migration scenarios (planned, target 250-500 cases).
- `scripts/`: Reproducible multi-tool runner scripts for `safe-migrate`, `Squawk`, `Eugene`, `pgfence`, and `MigrationPilot` (planned).
- `results.json`: Machine-generated benchmark output to be committed once the corpus and runners are implemented.

## Scope & Integrity

- Every published benchmark scenario will link directly to its SQL file, seed script, and runner in this directory so anyone can audit and reproduce every reported number.
- Internal Rust performance/allocation micro-benchmarks (`docs/BENCHMARKS.md`) are intentionally excluded from the website.
- Benchmark databases are not bundled into `crates/safe-migrate-wasm`; the browser Playground embeds only the Hero row-count stops and the `live_tests/` rules catalog.
