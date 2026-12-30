# Local Performance Benchmarks

safe-migrate ships reproducible, non-CI performance and allocation scenarios in
`tests/performance_scenarios.rs` (wired through `src/internal_tests.rs`). They
validate final schema state and rollback correctness alongside timing and
allocation counts, so an optimization that breaks transaction cleanup fails the
benchmark.

## Running the suite

Requires **Rust 1.100+**. Always run in `--release` mode with `--test-threads=1`:

```sh
cargo test --release --locked --lib internal_tests::performance_scenarios_file::performance_scenarios -- --ignored --nocapture --test-threads=1
```

To run a single scenario (for example, the 1,000-statement ordered chain):

```sh
cargo test --release --locked --lib internal_tests::performance_scenarios_file::performance_scenarios::ordered_thousand_statement_chain -- --ignored --nocapture --test-threads=1
```

To verify statement undo journal equivalence (regular `#[test]`, not `#[ignore]`):

```sh
cargo test --release --locked --lib statement_undo_journal_matches_full_checkpoint_after_every_statement -- --nocapture
```

## Covered scenarios

| Scenario test | What it measures |
| --- | --- |
| `ordered_thousand_statement_chain` | End-to-end 1,000-statement migration chain analysis. |
| `long_transaction_rollback` | Large transaction undo and state restoration. |
| `large_baseline_short_chain_allocations` | Allocation footprint of a short chain over a 1,000-relation schema cache. |
| `large_baseline_rename_chain_allocations` | Allocation footprint of repeated renames over a large schema cache. |
| `large_baseline_schema_rename_allocations` | Allocation footprint of schema renames over a large schema cache. |
| `pre_state_capture_against_large_baselines` | Incremental `PreState` capture over a large schema cache. |
| `thousand_alter_mutations_against_large_baselines` | 1,000 `ALTER` mutations against a large schema cache. |
| `large_dependency_graph_lookup_index` | Dependency graph lookup scaling across large schemas. |
| `large_baseline_type_resolution_after_temp_rollback` | Type resolution after temporary-namespace rollback. |
| `large_graph_index_and_definition_update_allocations` | Graph index and view/routine definition update allocations. |
| `cache_encode_compress_encrypt_round_trip` | Cache V15 bincode + zstd + XChaCha20-Poly1305 round-trip throughput. |
| `location_rich_reports_with_many_findings` | Single-pass JSON and Markdown reporting with dense source-location findings. |

## Methodology notes

- **Use `--test-threads=1`**: allocation scenarios use a process-global counting
  allocator. Running tests in parallel attributes allocations from other tests
  to the scenario under measurement.
- **Compare on the same host and profile**: never compare `--release` timings
  against debug builds or across different machines.
- **No CI wall-clock gates**: timing thresholds are intentionally omitted from
  CI to avoid runner-noise flakes; use these scenarios for local before/after
  comparisons when optimizing parser, state, cache (V15), or graph hot paths.
- **Historical baselines**: earlier `v0.6.2`–`v0.8.0` point-in-time optimization
  logs are preserved in git history (`git log -p -- docs/BENCHMARKS.md`).
