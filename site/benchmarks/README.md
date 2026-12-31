# Open Detection Benchmark Corpus

This directory holds the reproducible, open-authority PostgreSQL migration safety benchmark corpus used to populate `/safe-migrate/benchmarks/`.

## Layout

- `seed/` — PostgreSQL schema and data seeding SQL for the shared test database.
- `cases/` — 250–500 real-world dangerous and safe SQL migration scenarios.
- `scripts/` — Reproducible multi-tool runner scripts (`safe-migrate`, `Squawk`, `Eugene`, `pgfence`, `MigrationPilot`).
- `results.json` — Machine-generated benchmark output read by Astro at build time to render `/benchmarks/`.

## Scope & Integrity

- Every benchmark scenario links directly to its SQL file, seed script, and runner in this directory so anyone can audit and reproduce every reported number.
- Internal Rust performance/allocation micro-benchmarks (`docs/BENCHMARKS.md`) are intentionally excluded from the website.
- Benchmark databases are not bundled into `crates/safe-migrate-wasm`; the browser Playground embeds only the Hero row-count stops and the `live_tests/` rules catalog.
