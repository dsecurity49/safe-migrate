// Implementation tests are compiled inside the crate so they can exercise
// invariants without promoting the mutable engine model to public API.
#[cfg(feature = "sync")]
pub(crate) use crate::_internal::test_support::LiveDatabaseGuard;

/// Live tests share disposable PostgreSQL fixtures and the `DATABASE_URL`
/// environment variable, so they must exclude each other and every
/// environment-mutating test. Both needs are served by one lock.
#[cfg(feature = "sync")]
pub(crate) fn live_database_test_lock() -> LiveDatabaseGuard {
    LiveDatabaseGuard::acquire()
}

#[path = "../tests/aborted_transaction_and_not_null_check_guards.rs"]
mod aborted_transaction_and_not_null_check_guards;
#[path = "../tests/ast_suppression_and_lock_hardening.rs"]
mod ast_suppression_and_lock_hardening;
#[path = "../tests/baseline_stats_and_cascade_guards.rs"]
mod baseline_stats_and_cascade_guards;
#[path = "../tests/cascade_and_alter_table_semantics.rs"]
mod cascade_and_alter_table_semantics;
#[path = "../tests/chain_execution.rs"]
mod chain_execution;
#[cfg(all(feature = "cli", feature = "sync", feature = "cache-io"))]
#[path = "../tests/cli_tests.rs"]
mod cli_tests;
#[path = "../tests/destructive_rules.rs"]
mod destructive_rules;
#[path = "../tests/directives_and_column_conflict_guards.rs"]
mod directives_and_column_conflict_guards;
#[path = "../tests/evidence_outcome.rs"]
mod evidence_outcome;
#[path = "../tests/exhaustive_fuzz.rs"]
mod exhaustive_fuzz;
#[path = "../tests/expression_parsing.rs"]
mod expression_parsing;
#[path = "../tests/invariant_sequences.rs"]
mod invariant_sequences_file;
#[cfg(feature = "sync")]
#[path = "../tests/live_auto_sync.rs"]
mod live_auto_sync;
#[cfg(feature = "sync")]
#[path = "../tests/live_cache_encryption.rs"]
mod live_cache_encryption;
#[cfg(feature = "sync")]
#[path = "../tests/live_catalog_sync.rs"]
mod live_catalog_sync;
#[cfg(feature = "sync")]
#[path = "../tests/live_cdc_oracle.rs"]
mod live_cdc_oracle;
#[cfg(feature = "sync")]
#[path = "../tests/live_differential_harness/mod.rs"]
mod live_differential_harness;
#[cfg(feature = "sync")]
#[path = "../tests/live_dml_oracle.rs"]
mod live_dml_oracle;
#[cfg(feature = "sync")]
#[path = "../tests/live_lock_modes.rs"]
mod live_lock_modes;
#[cfg(feature = "sync")]
#[path = "../tests/live_parity_oracle_file.rs"]
mod live_parity_oracle;
#[path = "../tests/lock_predictions.rs"]
mod lock_predictions;
#[path = "../tests/locks_rewrites_and_multi_table_ddl.rs"]
mod locks_rewrites_and_multi_table_ddl;
#[path = "../tests/metamorphic_invariants.rs"]
mod metamorphic_invariants;
#[cfg(feature = "cache-io")]
#[path = "../tests/offline_fixture_runner.rs"]
mod offline_fixture_runner;
#[path = "../tests/opt_in_indexes_constraints_timeouts.rs"]
mod opt_in_indexes_constraints_timeouts;
#[cfg(feature = "cache-io")]
#[path = "../tests/performance_scenarios.rs"]
mod performance_scenarios_file;
#[path = "../tests/pg18_constraints_and_replication.rs"]
mod pg18_constraints_and_replication;
#[path = "../tests/pg19_features.rs"]
mod pg19_features;
#[path = "../tests/replication_dml_and_transaction_rules.rs"]
mod replication_dml_and_transaction_rules;
#[path = "../tests/resolver_namespaces.rs"]
mod resolver_namespaces;
#[path = "../tests/reversibility.rs"]
mod reversibility;
#[path = "../tests/rls_defaults_and_type_rewrite_rules.rs"]
mod rls_defaults_and_type_rewrite_rules;
#[path = "../tests/rls_schema_enum_view_dml_rules.rs"]
mod rls_schema_enum_view_dml_rules;
#[path = "../tests/rule_evaluation/mod.rs"]
mod rule_evaluation;
#[path = "../tests/schema_sequence_state.rs"]
mod schema_sequence_state;
#[path = "../tests/state_machine_guards.rs"]
mod state_machine_guards;
#[path = "../tests/state_mutation/mod.rs"]
mod state_mutation;
#[path = "../tests/state_resolver_and_dml_accuracy.rs"]
mod state_resolver_and_dml_accuracy;
#[path = "../tests/test_isolation.rs"]
mod test_isolation;
#[path = "../tests/timeout_settings.rs"]
mod timeout_settings;
#[path = "../tests/transaction_lifecycle.rs"]
mod transaction_lifecycle;

#[path = "../tests/pk_txn_collation_dynamic_extension_rules.rs"]
mod pk_txn_collation_dynamic_extension_rules;
