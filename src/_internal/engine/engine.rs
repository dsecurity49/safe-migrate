//! Core analysis pipeline ([`SafeMigrateEngine`]).
//!
//! Discovers migration `.sql` files in lexical order, parses SQL statements via `squawk_syntax`,
//! extracts `StatementFact`s, resolves [`Mutation`]s against [`AnalysisState`], captures
//! selective [`PreState`] snapshots, applies state transitions, and runs all active lint rules.

use crate::_internal::analysis::evidence::{EvidenceCode, EvidenceLocation, EvidenceScope};
use crate::_internal::analysis::mutations::Mutation;
use crate::_internal::analysis::outcome::AnalysisOutcome;
use crate::_internal::analysis::resolver::Resolver;
#[cfg(test)]
use crate::_internal::analysis::state::PreStateReadSet;
use crate::_internal::analysis::state::{AnalysisState, PreState};
use crate::_internal::analysis::transaction::TransactionFrameKind;
use crate::_internal::ast::visitor::AstVisitor;
use crate::_internal::engine::pre_state_footprint;
use crate::_internal::report::violations::{ReportFinding, SourceLocation, Violation};
use crate::_internal::rules::registry;
use crate::_internal::rules::{Rule, RuleContext, TransitionRecord};
use crate::api::config::Config;
use squawk_syntax::{
    Parse, SyntaxKind,
    ast::{AstNode, SourceFile},
};
use std::collections::{HashMap, HashSet};

/// Byte-offset to line/column lookup built once per source file.
struct LineIndex<'a> {
    sql: &'a str,
    line_starts: Vec<usize>,
}

impl<'a> LineIndex<'a> {
    fn new(sql: &'a str) -> Self {
        let mut line_starts = vec![0];
        line_starts.extend(
            sql.bytes()
                .enumerate()
                .filter_map(|(index, byte)| (byte == b'\n').then_some(index + 1)),
        );
        Self { sql, line_starts }
    }

    fn location(&self, start: usize) -> Option<(usize, usize)> {
        if start > self.sql.len() || !self.sql.is_char_boundary(start) {
            return None;
        }
        let line = self.line_starts.partition_point(|offset| *offset <= start);
        let line_start = self.line_starts[line.saturating_sub(1)];
        Some((line, self.sql[line_start..start].chars().count() + 1))
    }
}

enum StatementCheckpoint {
    Full(Option<Box<AnalysisState>>),
    TransactionUndo {
        transaction_depth: usize,
        undo_len: usize,
    },
    StatementUndo,
    TransactionControl {
        shape: Vec<(TransactionFrameKind, usize)>,
    },
}

fn create_table_has_foreign_key_constraint(create_table: &squawk_syntax::ast::CreateTable) -> bool {
    use squawk_syntax::ast;
    if let Some(table_arg_list) = create_table.table_arg_list() {
        for arg in table_arg_list.args() {
            match arg {
                ast::TableArg::TableConstraint(ast::TableConstraint::ForeignKeyConstraint(_)) => {
                    return true;
                }
                ast::TableArg::Column(column)
                    if column.clauses().any(|c| {
                        matches!(
                            c,
                            ast::ColumnClause::ColumnConstraint(
                                ast::ColumnConstraint::ReferencesConstraint(_)
                            )
                        )
                    }) =>
                {
                    return true;
                }
                _ => (),
            }
        }
    }
    false
}

/// Exhaustive DDL slowness classifier matching PostgreSQL lock/rewrite behavior
/// without pulling in the full `squawk-linter` crate graph.
fn possibly_slow_stmt(stmt: &squawk_syntax::ast::Stmt) -> bool {
    use squawk_syntax::ast;
    match stmt {
        ast::Stmt::CreateTable(create_table) => {
            create_table_has_foreign_key_constraint(create_table)
        }
        ast::Stmt::AlterAggregate(_)
        | ast::Stmt::AlterCollation(_)
        | ast::Stmt::AlterConversion(_)
        | ast::Stmt::AlterDatabase(_)
        | ast::Stmt::AlterDefaultPrivileges(_)
        | ast::Stmt::AlterDomain(_)
        | ast::Stmt::AlterEventTrigger(_)
        | ast::Stmt::AlterExtension(_)
        | ast::Stmt::AlterForeignDataWrapper(_)
        | ast::Stmt::AlterForeignTable(_)
        | ast::Stmt::AlterFunction(_)
        | ast::Stmt::AlterGroup(_)
        | ast::Stmt::AlterIndex(_)
        | ast::Stmt::AlterLanguage(_)
        | ast::Stmt::AlterLargeObject(_)
        | ast::Stmt::AlterMaterializedView(_)
        | ast::Stmt::AlterOperator(_)
        | ast::Stmt::AlterOperatorClass(_)
        | ast::Stmt::AlterOperatorFamily(_)
        | ast::Stmt::AlterPolicy(_)
        | ast::Stmt::AlterPropertyGraph(_)
        | ast::Stmt::AlterProcedure(_)
        | ast::Stmt::AlterPublication(_)
        | ast::Stmt::AlterRole(_)
        | ast::Stmt::AlterRoutine(_)
        | ast::Stmt::AlterRule(_)
        | ast::Stmt::AlterSchema(_)
        | ast::Stmt::AlterSequence(_)
        | ast::Stmt::AlterServer(_)
        | ast::Stmt::AlterStatistics(_)
        | ast::Stmt::AlterSubscription(_)
        | ast::Stmt::AlterSystem(_)
        | ast::Stmt::AlterTable(_)
        | ast::Stmt::AlterTablespace(_)
        | ast::Stmt::AlterTextSearchConfiguration(_)
        | ast::Stmt::AlterTextSearchDictionary(_)
        | ast::Stmt::AlterTextSearchParser(_)
        | ast::Stmt::AlterTextSearchTemplate(_)
        | ast::Stmt::AlterTrigger(_)
        | ast::Stmt::AlterType(_)
        | ast::Stmt::AlterUser(_)
        | ast::Stmt::AlterUserMapping(_)
        | ast::Stmt::AlterView(_)
        | ast::Stmt::CreateAccessMethod(_)
        | ast::Stmt::CreateAggregate(_)
        | ast::Stmt::CreateCast(_)
        | ast::Stmt::CreateCollation(_)
        | ast::Stmt::CreateConversion(_)
        | ast::Stmt::CreateDatabase(_)
        | ast::Stmt::CreateDomain(_)
        | ast::Stmt::CreateEventTrigger(_)
        | ast::Stmt::CreateExtension(_)
        | ast::Stmt::CreateForeignDataWrapper(_)
        | ast::Stmt::CreateForeignTable(_)
        | ast::Stmt::CreateFunction(_)
        | ast::Stmt::CreateGroup(_)
        | ast::Stmt::CreateIndex(_)
        | ast::Stmt::CreateLanguage(_)
        | ast::Stmt::CreateMaterializedView(_)
        | ast::Stmt::CreateOperator(_)
        | ast::Stmt::CreateOperatorClass(_)
        | ast::Stmt::CreateOperatorFamily(_)
        | ast::Stmt::CreatePolicy(_)
        | ast::Stmt::CreatePropertyGraph(_)
        | ast::Stmt::CreateProcedure(_)
        | ast::Stmt::CreatePublication(_)
        | ast::Stmt::CreateRole(_)
        | ast::Stmt::CreateRule(_)
        | ast::Stmt::CreateSchema(_)
        | ast::Stmt::CreateSequence(_)
        | ast::Stmt::CreateServer(_)
        | ast::Stmt::CreateStatistics(_)
        | ast::Stmt::CreateSubscription(_)
        | ast::Stmt::CreateTableAs(_)
        | ast::Stmt::SelectInto(_)
        | ast::Stmt::CreateTablespace(_)
        | ast::Stmt::CreateTextSearchConfiguration(_)
        | ast::Stmt::CreateTextSearchDictionary(_)
        | ast::Stmt::CreateTextSearchParser(_)
        | ast::Stmt::CreateTextSearchTemplate(_)
        | ast::Stmt::CreateTransform(_)
        | ast::Stmt::CreateTrigger(_)
        | ast::Stmt::CreateType(_)
        | ast::Stmt::CreateUser(_)
        | ast::Stmt::CreateUserMapping(_)
        | ast::Stmt::CreateView(_)
        | ast::Stmt::DropAccessMethod(_)
        | ast::Stmt::DropAggregate(_)
        | ast::Stmt::DropCast(_)
        | ast::Stmt::DropCollation(_)
        | ast::Stmt::DropConversion(_)
        | ast::Stmt::DropDatabase(_)
        | ast::Stmt::DropDomain(_)
        | ast::Stmt::DropEventTrigger(_)
        | ast::Stmt::DropExtension(_)
        | ast::Stmt::DropForeignDataWrapper(_)
        | ast::Stmt::DropForeignTable(_)
        | ast::Stmt::DropFunction(_)
        | ast::Stmt::DropGroup(_)
        | ast::Stmt::DropIndex(_)
        | ast::Stmt::DropLanguage(_)
        | ast::Stmt::DropMaterializedView(_)
        | ast::Stmt::DropOperator(_)
        | ast::Stmt::DropOperatorClass(_)
        | ast::Stmt::DropOperatorFamily(_)
        | ast::Stmt::DropOwned(_)
        | ast::Stmt::DropPolicy(_)
        | ast::Stmt::DropPropertyGraph(_)
        | ast::Stmt::DropProcedure(_)
        | ast::Stmt::DropPublication(_)
        | ast::Stmt::DropRole(_)
        | ast::Stmt::DropRoutine(_)
        | ast::Stmt::DropRule(_)
        | ast::Stmt::DropSchema(_)
        | ast::Stmt::DropSequence(_)
        | ast::Stmt::DropServer(_)
        | ast::Stmt::DropStatistics(_)
        | ast::Stmt::DropSubscription(_)
        | ast::Stmt::DropTable(_)
        | ast::Stmt::DropTablespace(_)
        | ast::Stmt::DropTextSearchConfig(_)
        | ast::Stmt::DropTextSearchDict(_)
        | ast::Stmt::DropTextSearchParser(_)
        | ast::Stmt::DropTextSearchTemplate(_)
        | ast::Stmt::DropTransform(_)
        | ast::Stmt::DropTrigger(_)
        | ast::Stmt::DropType(_)
        | ast::Stmt::DropUser(_)
        | ast::Stmt::DropUserMapping(_)
        | ast::Stmt::DropView(_)
        | ast::Stmt::Cluster(_)
        | ast::Stmt::CommentOn(_)
        | ast::Stmt::ImportForeignSchema(_)
        | ast::Stmt::Load(_)
        | ast::Stmt::Lock(_)
        | ast::Stmt::Refresh(_)
        | ast::Stmt::Reindex(_)
        | ast::Stmt::Truncate(_)
        | ast::Stmt::Vacuum(_) => true,
        ast::Stmt::Analyze(_)
        | ast::Stmt::Begin(_)
        | ast::Stmt::Call(_)
        | ast::Stmt::Checkpoint(_)
        | ast::Stmt::Close(_)
        | ast::Stmt::Commit(_)
        | ast::Stmt::CompoundSelect(_)
        | ast::Stmt::Copy(_)
        | ast::Stmt::Deallocate(_)
        | ast::Stmt::Declare(_)
        | ast::Stmt::Delete(_)
        | ast::Stmt::Discard(_)
        | ast::Stmt::Do(_)
        | ast::Stmt::EmptyStmt(_)
        | ast::Stmt::Execute(_)
        | ast::Stmt::Explain(_)
        | ast::Stmt::Fetch(_)
        | ast::Stmt::Grant(_)
        | ast::Stmt::Insert(_)
        | ast::Stmt::Listen(_)
        | ast::Stmt::Merge(_)
        | ast::Stmt::Move(_)
        | ast::Stmt::Notify(_)
        | ast::Stmt::ParenSelect(_)
        | ast::Stmt::Prepare(_)
        | ast::Stmt::PrepareTransaction(_)
        | ast::Stmt::Reassign(_)
        | ast::Stmt::ReleaseSavepoint(_)
        | ast::Stmt::Reset(_)
        | ast::Stmt::Revoke(_)
        | ast::Stmt::Repack(_)
        | ast::Stmt::Rollback(_)
        | ast::Stmt::SavepointCreate(_)
        | ast::Stmt::SecurityLabel(_)
        | ast::Stmt::Select(_)
        | ast::Stmt::Set(_)
        | ast::Stmt::SetConstraints(_)
        | ast::Stmt::SetRole(_)
        | ast::Stmt::SetSessionAuth(_)
        | ast::Stmt::ResetRole(_)
        | ast::Stmt::ResetSessionAuth(_)
        | ast::Stmt::SetTransaction(_)
        | ast::Stmt::Show(_)
        | ast::Stmt::Table(_)
        | ast::Stmt::Unlisten(_)
        | ast::Stmt::Update(_)
        | ast::Stmt::Values(_)
        | ast::Stmt::Wait(_) => false,
    }
}

/// Returns `true` when a statement acquires table locks or performs work that
/// warrants `lock_timeout` and `statement_timeout` checks.
fn needs_timeout_check(stmt: &squawk_syntax::ast::Stmt, mutations: &[Mutation]) -> bool {
    possibly_slow_stmt(stmt)
        || (matches!(stmt, squawk_syntax::ast::Stmt::CreateTable(_))
            && mutations
                .iter()
                .any(|m| matches!(m, Mutation::CreateTable(ct) if ct.partition_of.is_some())))
}

fn is_transaction_control(mutation: &Mutation) -> bool {
    matches!(
        mutation,
        Mutation::BeginTransaction
            | Mutation::CommitTransaction
            | Mutation::CommitAndChain
            | Mutation::RollbackTransaction
            | Mutation::RollbackAndChain
            | Mutation::RollbackToSavepoint(_)
            | Mutation::Savepoint(_)
            | Mutation::ReleaseSavepoint(_)
    )
}

fn is_pure_transaction_control(mutations: &[Mutation]) -> bool {
    let mut control = false;
    for mutation in mutations {
        if is_transaction_control(mutation) {
            if control {
                return false;
            }
            control = true;
        } else if !matches!(mutation, Mutation::CheckTimeouts { .. }) {
            return false;
        }
    }
    control
}

impl StatementCheckpoint {
    fn capture(
        state: &mut AnalysisState,
        mutations: &[Mutation],
        force_full: bool,
        transaction_control: bool,
    ) -> Self {
        debug_assert!(
            state.local.statement_undo_log.is_none(),
            "the previous statement's undo journal must be closed before the next checkpoint"
        );
        state.local.statement_snapshot_ids.clear();
        if !force_full {
            if is_pure_transaction_control(mutations) {
                let shape = state.transaction_shape();
                state.begin_statement_undo();
                return Self::TransactionControl { shape };
            }
            if !transaction_control {
                if let Some((transaction_depth, undo_len)) = state.transaction_undo_checkpoint() {
                    return Self::TransactionUndo {
                        transaction_depth,
                        undo_len,
                    };
                }
                state.begin_statement_undo();
                return Self::StatementUndo;
            }
        }
        Self::Full(Some(Box::new(state.clone())))
    }

    fn restore(&mut self, state: &mut AnalysisState) -> Result<(), String> {
        match self {
            Self::Full(checkpoint) => {
                let Some(checkpoint) = checkpoint.take() else {
                    return Err("statement checkpoint was already restored".to_string());
                };
                *state = *checkpoint;
                Ok(())
            }
            Self::TransactionUndo {
                transaction_depth,
                undo_len,
            } => state
                .rollback_to_transaction_undo_checkpoint(*transaction_depth, *undo_len)
                .map_err(str::to_string),
            Self::StatementUndo => state.rollback_statement_undo().map_err(str::to_string),
            Self::TransactionControl { shape } => {
                if state.transaction_shape() != *shape {
                    return Err(
                        "transaction-control statement changed transaction structure before failing"
                            .to_string(),
                    );
                }
                state.rollback_statement_undo().map_err(str::to_string)
            }
        }
    }

    fn finish(self, state: &mut AnalysisState) {
        if matches!(self, Self::StatementUndo | Self::TransactionControl { .. }) {
            state.commit_statement_undo();
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum StatementCheckpointMode {
    Journal,
    Full,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg(test)]
enum PreStateCaptureMode {
    Selective,
    Full,
}

pub(crate) struct SafeMigrateEngine {
    config: Config,
    rules: Vec<Box<dyn Rule>>,
    #[cfg(test)]
    pre_state_mode: PreStateCaptureMode,
    #[cfg(test)]
    statement_checkpoint_mode: StatementCheckpointMode,
}

impl SafeMigrateEngine {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            config,
            rules: registry::build_primary_rules(),
            #[cfg(test)]
            pre_state_mode: PreStateCaptureMode::Selective,
            #[cfg(test)]
            statement_checkpoint_mode: StatementCheckpointMode::Journal,
        }
    }

    /// Verifies selective capture against the full snapshot in tests.
    #[cfg(test)]
    pub(crate) fn with_full_pre_state_for_tests(mut self) -> Self {
        self.pre_state_mode = PreStateCaptureMode::Full;
        self
    }

    /// Verifies the statement undo journal against the full checkpoint in tests.
    #[cfg(test)]
    pub(crate) fn with_full_statement_checkpoint_for_tests(mut self) -> Self {
        self.statement_checkpoint_mode = StatementCheckpointMode::Full;
        self
    }

    fn force_full_statement_checkpoint(&self) -> bool {
        #[cfg(test)]
        {
            self.statement_checkpoint_mode == StatementCheckpointMode::Full
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    /// Returns primary rule IDs in evaluation order.
    #[cfg(test)]
    #[cfg(feature = "cli")]
    pub(crate) fn primary_rule_ids(&self) -> Vec<&'static str> {
        registry::primary_rule_ids().collect()
    }

    #[cfg(test)]
    pub(crate) fn analyze_chain(
        &self,
        files: &[(String, String)],
        state: &mut AnalysisState,
    ) -> Result<Vec<Violation>, Vec<String>> {
        let mut all_violations = Vec::new();
        for (filename, sql) in files {
            let violations = self.analyze_single_file(filename, sql, state)?;
            all_violations.extend(violations);
        }
        // Stable ordering keeps reports reproducible across files.
        all_violations.sort_by(|a, b| {
            a.tier
                .cmp(&b.tier)
                .then_with(|| match (&a.source_range, &b.source_range) {
                    (Some(ar), Some(br)) => ar
                        .start()
                        .cmp(&br.start())
                        .then_with(|| ar.end().cmp(&br.end())),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                })
                .then_with(|| a.object_name.cmp(&b.object_name))
                .then_with(|| a.rule_id.cmp(b.rule_id))
        });
        Ok(all_violations)
    }

    #[cfg(test)]
    pub(crate) fn analyze(
        &self,
        sql: &str,
        state: &mut AnalysisState,
    ) -> Result<Vec<Violation>, Vec<String>> {
        self.analyze_chain(&[("inline".to_string(), sql.to_string())], state)
    }

    /// Analyze ordered files and retain reportable source locations for every
    /// finding. The original `analyze_chain` API remains available to callers
    /// that only need violations.
    pub(crate) fn analyze_chain_with_locations(
        &self,
        files: &[(String, String)],
        state: &mut AnalysisState,
    ) -> Result<Vec<ReportFinding>, Vec<String>> {
        let mut findings = Vec::new();
        let file_order: Vec<String> = files.iter().map(|(name, _)| name.clone()).collect();

        for (file_index, (filename, sql)) in files.iter().enumerate() {
            let normalized_sql = Self::normalize_execute(sql);
            let parsed = SourceFile::parse(&normalized_sql);
            let statement_ranges: Vec<_> = parsed
                .tree()
                .stmts()
                .map(|statement| statement.syntax().text_range())
                .collect();
            let violations =
                self.analyze_parsed_file(filename, &normalized_sql, sql, &parsed, state)?;
            let line_index = LineIndex::new(sql);
            findings.extend(
                violations
                    .into_iter()
                    .map(|violation| {
                        let statement_index = violation.source_range.and_then(|range| {
                            // Statement ranges are sorted and non-overlapping; use
                            // partition_point to find the candidate in O(log n).
                            let i =
                                statement_ranges.partition_point(|s| s.start() <= range.start());
                            i.checked_sub(1)
                                .filter(|&i| statement_ranges[i].contains_range(range))
                                .map(|i| i + 1)
                        });
                        let certainty =
                            crate::_internal::report::violations::certainty_for_statement(
                                state.evidence(),
                                &file_order,
                                file_index,
                                statement_index,
                                state.pg_version().is_asserted(),
                            );
                        ReportFinding {
                            location: Self::source_location(
                                filename,
                                &line_index,
                                violation.source_range,
                            ),
                            statement_index,
                            certainty,
                            violation,
                        }
                    })
                    .map(|finding| (file_index, finding)),
            );
        }

        findings.sort_by(|(a_index, a), (b_index, b)| {
            a.violation
                .tier
                .cmp(&b.violation.tier)
                .then_with(|| a_index.cmp(b_index))
                .then_with(|| match (&a.location, &b.location) {
                    (Some(a_location), Some(b_location)) => a_location
                        .line
                        .cmp(&b_location.line)
                        .then_with(|| a_location.column.cmp(&b_location.column)),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                })
                .then_with(|| a.violation.object_name.cmp(&b.violation.object_name))
                .then_with(|| a.violation.rule_id.cmp(b.violation.rule_id))
        });

        Ok(findings.into_iter().map(|(_, finding)| finding).collect())
    }

    #[cfg(test)]
    pub(crate) fn analyze_with_locations(
        &self,
        filename: String,
        sql: String,
        state: &mut AnalysisState,
    ) -> Result<Vec<ReportFinding>, Vec<String>> {
        self.analyze_chain_with_locations(&[(filename, sql)], state)
    }

    /// Analyze a migration chain and return immutable findings, confidence, and
    /// conservative-analysis evidence together.
    pub(crate) fn analyze_chain_outcome_with_locations(
        &self,
        files: &[(String, String)],
        state: &mut AnalysisState,
    ) -> Result<AnalysisOutcome<ReportFinding>, Vec<String>> {
        let findings = self.analyze_chain_with_locations(files, state)?;
        Ok(AnalysisOutcome::new(
            findings,
            state.confidence().clone(),
            state.evidence().to_vec(),
        )
        .with_file_order(files.iter().map(|(f, _)| f.clone()).collect()))
    }

    /// Returns `true` when `stmt` cannot run inside a PostgreSQL transaction block,
    /// matching Flyway's automatic non-transactional script detection.
    fn stmt_disallows_transaction_block(stmt: &squawk_syntax::ast::Stmt) -> bool {
        use crate::_internal::analysis::facts::{
            AlterTableActionFact, ReindexTargetKindFact, StatementFact,
        };
        if matches!(stmt, squawk_syntax::ast::Stmt::Discard(_)) {
            return true;
        }
        match AstVisitor::extract(stmt) {
            Some(
                StatementFact::CreateIndex {
                    concurrently: true, ..
                }
                | StatementFact::DropIndex {
                    concurrently: true, ..
                }
                | StatementFact::Reindex {
                    concurrently: true, ..
                }
                | StatementFact::Reindex {
                    target_kind:
                        ReindexTargetKindFact::Schema
                        | ReindexTargetKindFact::Database
                        | ReindexTargetKindFact::System,
                    ..
                }
                | StatementFact::Vacuum { .. }
                | StatementFact::Repack { .. }
                | StatementFact::Wait
                | StatementFact::ValidateGuc { .. }
                | StatementFact::CreateDatabase { .. }
                | StatementFact::DropDatabase { .. }
                | StatementFact::CreateTablespace { .. }
                | StatementFact::DropTablespace { .. }
                | StatementFact::AlterSystem { .. }
                | StatementFact::CreateSubscription(_)
                | StatementFact::DropSubscription(_),
            ) => true,
            Some(StatementFact::Cluster(cluster)) if cluster.table.is_none() => true,
            Some(StatementFact::AlterTable { actions, .. }) => actions.iter().any(|action| {
                matches!(
                    action,
                    AlterTableActionFact::DetachPartition {
                        mode: crate::_internal::analysis::facts::DetachPartitionMode::Concurrently,
                        ..
                    }
                )
            }),
            _ => false,
        }
    }

    /// Analyze one migration and return immutable findings, confidence, and
    /// conservative-analysis evidence together.
    #[cfg(test)]
    pub(crate) fn analyze_outcome_with_locations(
        &self,
        filename: String,
        sql: String,
        state: &mut AnalysisState,
    ) -> Result<AnalysisOutcome<ReportFinding>, Vec<String>> {
        self.analyze_chain_outcome_with_locations(&[(filename, sql)], state)
    }

    #[cfg(test)]
    fn analyze_single_file(
        &self,
        filename: &str,
        sql: &str,
        state: &mut AnalysisState,
    ) -> Result<Vec<Violation>, Vec<String>> {
        let normalized = Self::normalize_execute(sql);
        let parsed = SourceFile::parse(&normalized);
        self.analyze_parsed_file(filename, &normalized, sql, &parsed, state)
    }

    /// Analyze one file statement by statement. Each statement is atomic: its
    /// state, findings, and deduplication keys are kept only if every action
    /// succeeds.
    fn analyze_parsed_file(
        &self,
        filename: &str,
        sql: &str,
        original_sql: &str,
        parsed: &Parse<SourceFile>,
        state: &mut AnalysisState,
    ) -> Result<Vec<Violation>, Vec<String>> {
        // The state machine needs the deployment's identity to judge statements
        // about it, and the configuration is where that is stated. Every
        // analysis path funnels through here, so the fact is applied once
        // rather than by each caller.
        state.set_target_database(self.config.target_database().map(str::to_owned));
        if original_sql.starts_with('\u{FEFF}') {
            return Err(vec![
                "syntax error at or near UTF-8 BOM (\u{FEFF})".to_string(),
            ]);
        }
        if let Some(meta_cmd) = find_psql_meta_command(original_sql) {
            return Err(vec![format!(
                "syntax error at or near \"{meta_cmd}\": psql meta-commands are not valid PostgreSQL SQL"
            )]);
        }
        // `squawk-syntax` 2.75.0's `validate_partition_strategy` rejects
        // PostgreSQL-valid quoted/uppercase strategies like `"RANGE"` and
        // treats unknown strategy names as syntax errors instead of PG's
        // SQLSTATE 22023. Defer partition strategy validation to safe-migrate's
        // own `chain-conflict` rule, which matches PostgreSQL's `pg_strcasecmp`.
        let raw_errors: Vec<_> = parsed
            .errors()
            .into_iter()
            .filter(|e| {
                !e.message()
                    .starts_with("unrecognized partitioning strategy `")
            })
            .collect();
        if !raw_errors.is_empty() {
            let line_index = LineIndex::new(sql);
            let errors: Vec<String> = raw_errors
                .iter()
                .map(|e| {
                    let loc = line_index
                        .location(usize::from(e.range().start()))
                        .map(|(line, col)| format!(" (line {line}, col {col})"))
                        .unwrap_or_default();
                    match e.hint() {
                        Some(hint) => format!("{}{loc} (hint: {hint})", e.message()),
                        None => format!("{}{loc}", e.message()),
                    }
                })
                .collect();
            return Err(errors);
        }
        if state.pg_version().num().is_none_or(|v| v <= 199_999) {
            for node in parsed.tree().syntax().descendants() {
                if matches!(
                    node.kind(),
                    SyntaxKind::MERGE_PARTITIONS | SyntaxKind::SPLIT_PARTITION
                ) {
                    return Err(vec![
                        "syntax error: MERGE PARTITIONS / SPLIT PARTITION is not supported in PostgreSQL 14-19"
                            .to_string(),
                    ]);
                }
            }
        }

        let mut all_violations = Vec::new();
        let mut warned_keys = HashSet::new();
        let mut tx_violation_marks: Vec<(Option<String>, usize)> = Vec::new();
        let mut pre_state = PreState::default();

        let mut file_ignores = HashMap::new();
        for token in parsed
            .tree()
            .syntax()
            .descendants_with_tokens()
            .filter_map(|it| it.into_token())
            .filter(|token| token.kind() == SyntaxKind::COMMENT)
        {
            let mut dummy = HashMap::new();
            Self::parse_directives(
                token.text(),
                token.text_range(),
                &mut file_ignores,
                &mut dummy,
            );
        }

        let stmts: Vec<_> = parsed.tree().stmts().collect();
        let should_open_implicit_tx = match self.config.explicit_assume_in_transaction() {
            Some(explicit) => explicit,
            None => match self.config.framework() {
                Some(crate::api::FrameworkPreset::Prisma) => stmts.len() > 1,
                Some(crate::api::FrameworkPreset::Flyway) => {
                    // Flyway defaults to mixed=false: only pure non-transactional scripts
                    // run outside an implicit transaction; mixed scripts are rejected.
                    stmts.is_empty() || !stmts.iter().all(Self::stmt_disallows_transaction_block)
                }
                Some(preset) => preset.assumes_in_transaction(),
                None => false,
            },
        };
        let opened_implicit_tx = should_open_implicit_tx && !state.in_transaction();
        if opened_implicit_tx {
            let _ = state.apply(&Mutation::BeginTransaction, None);
        }

        for (statement_offset, stmt) in stmts.into_iter().enumerate() {
            state.set_evidence_location(Some(EvidenceLocation {
                file: filename.to_string(),
                statement_index: statement_offset + 1,
            }));
            let mut stmt_ignores = HashMap::new();

            let is_trivia =
                |kind: SyntaxKind| matches!(kind, SyntaxKind::WHITESPACE | SyntaxKind::COMMENT);
            let first_non_trivia = stmt
                .syntax()
                .descendants_with_tokens()
                .filter_map(|it| it.into_token())
                .find(|t| !is_trivia(t.kind()));
            let last_non_trivia = stmt
                .syntax()
                .descendants_with_tokens()
                .filter_map(|it| it.into_token())
                .filter(|t| !is_trivia(t.kind()))
                .last();

            if let Some(ref first_tok) = first_non_trivia {
                let mut leading_tokens = Vec::new();
                let mut has_prev_non_trivia = false;
                let mut cur = first_tok.prev_token();
                while let Some(tok) = cur {
                    if !is_trivia(tok.kind()) {
                        has_prev_non_trivia = true;
                        break;
                    }
                    leading_tokens.push(tok.clone());
                    cur = tok.prev_token();
                }
                leading_tokens.reverse();
                // Skip trivia on the previous statement's line so its trailing
                // comment does not leak into this statement.
                let mut past_prev_line = !has_prev_non_trivia;
                for tok in leading_tokens {
                    if !past_prev_line {
                        if tok.text().contains('\n') {
                            past_prev_line = true;
                        }
                        continue;
                    }
                    if tok.kind() == SyntaxKind::COMMENT {
                        let mut dummy = HashMap::new();
                        Self::parse_directives(
                            tok.text(),
                            tok.text_range(),
                            &mut dummy,
                            &mut stmt_ignores,
                        );
                    }
                }
            }

            if let Some(ref last_tok) = last_non_trivia {
                let mut cur = last_tok.next_token();
                let mut saw_semicolon = last_tok.kind() == SyntaxKind::SEMICOLON;
                while let Some(tok) = cur {
                    if tok.kind() == SyntaxKind::SEMICOLON && !saw_semicolon {
                        saw_semicolon = true;
                        cur = tok.next_token();
                        continue;
                    }
                    if !is_trivia(tok.kind()) {
                        break;
                    }
                    if tok.kind() == SyntaxKind::COMMENT {
                        let mut dummy = HashMap::new();
                        Self::parse_directives(
                            tok.text(),
                            tok.text_range(),
                            &mut dummy,
                            &mut stmt_ignores,
                        );
                    }
                    if tok.text().contains('\n') {
                        break;
                    }
                    cur = tok.next_token();
                }
            }

            if let (Some(first_tok), Some(last_tok)) = (&first_non_trivia, &last_non_trivia) {
                let body_start = first_tok.text_range().start();
                let body_end = last_tok.text_range().end();
                for token in stmt
                    .syntax()
                    .descendants_with_tokens()
                    .filter_map(|it| it.into_token())
                    .filter(|token| {
                        token.kind() == SyntaxKind::COMMENT
                            && token.text_range().start() >= body_start
                            && token.text_range().end() <= body_end
                    })
                {
                    let mut dummy = HashMap::new();
                    Self::parse_directives(
                        token.text(),
                        token.text_range(),
                        &mut dummy,
                        &mut stmt_ignores,
                    );
                }
            }

            // Capture raw statement text for sql field on violations (strip leading comments)
            // Use original_sql to preserve EXECUTE '...' instead of normalized DO block
            let raw_start = usize::from(stmt.syntax().text_range().start());
            let raw_end = usize::from(stmt.syntax().text_range().end());
            let raw_stmt = if raw_start < original_sql.len() && raw_end <= original_sql.len() {
                &original_sql[raw_start..raw_end]
            } else {
                // Fallback (should not occur since lengths are preserved byte-for-byte)
                sql.get(raw_start..raw_end).unwrap_or("")
            };
            let stmt_text = Self::strip_sql_leading_comments(raw_stmt);

            // PostgreSQL executes a statement atomically. Keep both state
            // and diagnostics local until all resolved actions succeed so an
            // earlier action in a failed compound statement cannot leak
            // state, findings, or deduplication keys. A parsed statement
            // without a typed extractor is explicitly opaque: silently
            // ignoring it would claim exact confidence for later SQL.
            let mut statement_violations = Vec::new();
            let mut statement_warned_keys = HashSet::new();
            let mut stmt_tx_events: Vec<(u8, Option<String>)> = Vec::new();
            let mut fallback_source_range: Option<squawk_rowan::TextRange> = None;
            // Syntax-level PostgreSQL version gates for options not carried in typed mutations.
            let syntax_version_conflict: Option<String> = state.pg_version().num().and_then(|ver| {
                match &stmt {
                    squawk_syntax::ast::Stmt::Vacuum(v) if ver < 160_000 => {
                        let has_process_main = v.vacuum_option_list().is_some_and(|opts| {
                            opts.syntax().children().any(|opt| {
                                opt.descendants_with_tokens()
                                    .filter_map(|e| e.into_token())
                                    .find(|tok| !tok.kind().is_trivia())
                                    .is_some_and(|tok| {
                                        AstVisitor::resolve_identifier_token(tok.text())
                                            == "process_main"
                                    })
                            })
                        });
                        has_process_main.then(|| {
                            format!("VACUUM (PROCESS_MAIN) requires PostgreSQL 16 or later, but the baseline reports {ver}")
                        })
                    }
                    squawk_syntax::ast::Stmt::Copy(c) if ver < 170_000 => {
                        let has_on_error = c.copy_option_list().is_some_and(|opts| {
                            opts.syntax().children().any(|opt| {
                                opt.descendants_with_tokens()
                                    .filter_map(|e| e.into_token())
                                    .find(|tok| !tok.kind().is_trivia())
                                    .is_some_and(|tok| {
                                        AstVisitor::resolve_identifier_token(tok.text())
                                            == "on_error"
                                    })
                            })
                        });
                        has_on_error.then(|| {
                            format!("COPY ... ON_ERROR requires PostgreSQL 17 or later, but the baseline reports {ver}")
                        })
                    }
                    squawk_syntax::ast::Stmt::Insert(_)
                    | squawk_syntax::ast::Stmt::Update(_)
                    | squawk_syntax::ast::Stmt::Delete(_)
                    | squawk_syntax::ast::Stmt::Merge(_)
                        if ver < 180_000 =>
                    {
                        // Collect bound relation/alias names on the statement so `UPDATE t AS old ... RETURNING old.id`
                        // is recognized as a normal table/alias reference rather than PG 18 `RETURNING OLD`.
                        let mut bound_names: HashSet<String> = HashSet::new();
                        let stmt_alias_tok = match &stmt {
                            squawk_syntax::ast::Stmt::Insert(s) => s
                                .alias()
                                .and_then(|a| a.name())
                                .and_then(|n| n.syntax().first_token()),
                            squawk_syntax::ast::Stmt::Update(s) => s
                                .alias()
                                .and_then(|a| a.name())
                                .and_then(|n| n.syntax().first_token()),
                            squawk_syntax::ast::Stmt::Delete(s) => s
                                .alias()
                                .and_then(|a| a.name())
                                .and_then(|n| n.syntax().first_token()),
                            squawk_syntax::ast::Stmt::Merge(s) => s
                                .alias()
                                .and_then(|a| a.name())
                                .and_then(|n| n.syntax().first_token()),
                            _ => None,
                        };
                        if let Some(tok) = stmt_alias_tok {
                            bound_names.insert(AstVisitor::resolve_identifier_token(tok.text()));
                        }
                        for fi in stmt
                            .syntax()
                            .descendants()
                            .filter_map(squawk_syntax::ast::FromItem::cast)
                        {
                            if let Some(tok) = fi
                                .alias()
                                .and_then(|a| a.name())
                                .and_then(|n| n.syntax().first_token())
                            {
                                bound_names.insert(AstVisitor::resolve_identifier_token(tok.text()));
                            }
                        }
                        for rn in stmt
                            .syntax()
                            .descendants()
                            .filter_map(squawk_syntax::ast::RelationName::cast)
                        {
                            if let Some(tok) = rn
                                .relation_name_ref()
                                .and_then(|r| r.path_ref())
                                .and_then(|p| p.segment())
                                .and_then(|s| s.syntax().first_token())
                            {
                                bound_names.insert(AstVisitor::resolve_identifier_token(tok.text()));
                            }
                        }
                        for pr in stmt
                            .syntax()
                            .descendants()
                            .filter_map(squawk_syntax::ast::PathRef::cast)
                        {
                            if pr
                                .syntax()
                                .ancestors()
                                .any(|a| squawk_syntax::ast::ReturningClause::can_cast(a.kind()))
                            {
                                continue;
                            }
                            if let Some(tok) = pr.segment().and_then(|s| s.syntax().first_token()) {
                                bound_names.insert(AstVisitor::resolve_identifier_token(tok.text()));
                            }
                        }
                        let uses_old_new_returning = stmt.syntax().descendants().any(|n| {
                            let Some(rc) = squawk_syntax::ast::ReturningClause::cast(n) else {
                                return false;
                            };
                            if rc.returning_option_list().is_some() {
                                return true;
                            }
                            rc.syntax()
                                .descendants()
                                .filter_map(squawk_syntax::ast::FieldExpr::cast)
                                .any(|fe| {
                                    // Do not unwrap ParenExpr: `(old).id` is composite-column field
                                    // access (valid on PG < 18), not a bare `old.id` row qualifier.
                                    if let Some(squawk_syntax::ast::Expr::NameRef(nr)) = fe.base() {
                                        let qual = AstVisitor::resolve_name_ref(&nr);
                                        (qual == "old" || qual == "new")
                                            && !bound_names.contains(&qual)
                                    } else {
                                        false
                                    }
                                })
                        });
                        uses_old_new_returning.then(|| {
                            format!("RETURNING OLD / NEW requires PostgreSQL 18 or later, but the baseline reports {ver}")
                        })
                    }
                    _ => None,
                }
            });
            // Context for `CREATE SCHEMA s [AUTHORIZATION role] <embedded elements>`:
            // holds `(schema_name, optional_auth_role_override)` so embedded elements
            // execute with `s` prepended to `search_path` and `current_role` switched
            // to the authorization role, then restored on both success and failure.
            struct DoMutationMeta {
                is_conditional: bool,
                conditional_group_start: bool,
                conditional_group_end: bool,
                handler_for_scope: Option<usize>,
                exception_scopes: Vec<usize>,
                is_synthetic_outer_commit: bool,
                inner_stmt_start: bool,
                is_inner_tx_commit: bool,
                source_range: Option<squawk_rowan::TextRange>,
                compound_alter_targets: HashSet<crate::_internal::ast::identifiers::ObjectId>,
                compound_alter_mixed_targets: HashSet<crate::_internal::ast::identifiers::ObjectId>,
            }
            impl DoMutationMeta {
                fn plain() -> Self {
                    Self {
                        is_conditional: false,
                        conditional_group_start: false,
                        conditional_group_end: false,
                        handler_for_scope: None,
                        exception_scopes: Vec::new(),
                        is_synthetic_outer_commit: false,
                        inner_stmt_start: false,
                        is_inner_tx_commit: false,
                        source_range: None,
                        compound_alter_targets: HashSet::new(),
                        compound_alter_mixed_targets: HashSet::new(),
                    }
                }
            }
            let compute_compound_alter_targets = |muts: &[Mutation]| -> (
                HashSet<crate::_internal::ast::identifiers::ObjectId>,
                HashSet<crate::_internal::ast::identifiers::ObjectId>,
            ) {
                let mut alter_counts: std::collections::HashMap<
                    crate::_internal::ast::identifiers::ObjectId,
                    (usize, bool, bool),
                > = std::collections::HashMap::new();
                for m in muts {
                    if let Mutation::AlterTable(alter) = m {
                        let entry = alter_counts
                            .entry(alter.id.clone())
                            .or_insert((0, false, false));
                        entry.0 += 1;
                        if AnalysisState::alter_table_strong_lock_mode(&alter.action)
                            == Some(
                                crate::_internal::analysis::facts::LockModeFact::AccessExclusive,
                            )
                        {
                            entry.1 = true;
                        } else {
                            entry.2 = true;
                        }
                    }
                }
                let mut ae_targets = HashSet::new();
                let mut mixed_targets = HashSet::new();
                for (id, (count, has_ae, has_weaker)) in alter_counts {
                    if count >= 2 && has_ae {
                        ae_targets.insert(id.clone());
                        if has_weaker {
                            mixed_targets.insert(id);
                        }
                    }
                }
                (ae_targets, mixed_targets)
            };

            let mut embedded_schema_ctx: Option<(String, Option<(String, bool)>)> = None;
            let mut do_mutation_meta: Vec<DoMutationMeta> = Vec::new();
            let mut mutations = if let Some(reason) = syntax_version_conflict {
                vec![Mutation::Opaque(
                    crate::_internal::analysis::mutations::OpaqueMutation::SyntaxConflict(reason),
                )]
            } else if let squawk_syntax::ast::Stmt::CreateSchema(cs) = &stmt
                && cs.schema_elements().next().is_some()
            {
                match AstVisitor::extract_create_schema_facts(cs) {
                    Err(reason) => vec![Mutation::Opaque(
                        crate::_internal::analysis::mutations::OpaqueMutation::SyntaxConflict(
                            reason,
                        ),
                    )],
                    Ok(facts) if facts.is_empty() => vec![Mutation::Opaque(
                        crate::_internal::analysis::mutations::OpaqueMutation::UnsupportedStatement,
                    )],
                    Ok(facts) => {
                        let mut ms = Resolver::resolve(&facts[0], state);
                        if let Some(
                            crate::_internal::analysis::facts::StatementFact::CreateSchema {
                                name,
                                authorization,
                                ..
                            },
                        ) = facts.first()
                        {
                            let schema_name = name.name.resolve();
                            let auth_override = authorization
                                .as_ref()
                                .and_then(|role| state.role_fact_identity(role));
                            // Switch to the authorization role first so `$user` in `search_path`
                            // expands to the authorized role, then prepend `schema_name`.
                            let saved_path = state.local.search_path.clone();
                            let saved_role = state.local.current_role.clone();
                            let saved_role_known = state.local.current_role_known;
                            if let Some((ref role_name, role_known)) = auth_override {
                                state.local.current_role = role_name.clone();
                                state.local.current_role_known = role_known;
                                state.refresh_role_sensitive_search_path();
                            }
                            let schema_entry =
                                crate::_internal::analysis::namespace::SearchPathEntry::Schema(
                                    schema_name.clone(),
                                );
                            if state.local.search_path.first() != Some(&schema_entry) {
                                state.local.search_path.insert(0, schema_entry);
                            }
                            for fact in &facts[1..] {
                                ms.extend(Resolver::resolve(fact, state));
                            }
                            state.local.search_path = saved_path;
                            state.local.current_role = saved_role;
                            state.local.current_role_known = saved_role_known;
                            embedded_schema_ctx = Some((schema_name, auth_override));
                        } else {
                            for fact in &facts[1..] {
                                ms.extend(Resolver::resolve(fact, state));
                            }
                        }
                        ms
                    }
                }
            } else if let squawk_syntax::ast::Stmt::Do(do_node) = &stmt {
                let mut ms = vec![Mutation::Opaque(
                    crate::_internal::analysis::mutations::OpaqueMutation::DoBlock,
                )];
                do_mutation_meta.push(DoMutationMeta::plain());
                let is_normalized_execute = stmt_text
                    .trim_start()
                    .get(..7)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("EXECUTE"));
                let outer_in_tx = state.in_transaction();
                if !is_normalized_execute
                    && let Some(extracted) = super::do_block::extract_do_block(do_node)
                {
                    let is_benign_only_do =
                        !extracted.has_opaque_plpgsql && extracted.items.is_empty();
                    let mut inner_mutations: Vec<(Mutation, DoMutationMeta)> = Vec::new();
                    let mut preview_state = state.clone();
                    if !preview_state.in_transaction() {
                        let _ = preview_state.apply(&Mutation::BeginTransaction, None);
                    }
                    for item in extracted.items {
                        let is_cond = item.is_conditional;
                        let item_range = Some(item.source_range);
                        let mut stmt_muts: Vec<Mutation> = Vec::new();
                        match item.kind {
                            super::do_block::ExtractedDoKind::Commit { and_chain } => {
                                let m = if and_chain {
                                    Mutation::CommitAndChain
                                } else {
                                    Mutation::CommitTransaction
                                };
                                if outer_in_tx {
                                    stmt_muts.push(Mutation::Opaque(
                                        crate::_internal::analysis::mutations::OpaqueMutation::SyntaxConflict(
                                            "COMMIT/ROLLBACK is not allowed inside a DO block within an explicit transaction".to_string(),
                                        ),
                                    ));
                                } else {
                                    if !is_cond {
                                        let _ = preview_state.apply(&m, None);
                                        if !and_chain {
                                            let _ = preview_state
                                                .apply(&Mutation::BeginTransaction, None);
                                        }
                                    }
                                    stmt_muts.push(m);
                                }
                            }
                            super::do_block::ExtractedDoKind::Rollback { and_chain } => {
                                let m = if and_chain {
                                    Mutation::RollbackAndChain
                                } else {
                                    Mutation::RollbackTransaction
                                };
                                if outer_in_tx {
                                    stmt_muts.push(Mutation::Opaque(
                                        crate::_internal::analysis::mutations::OpaqueMutation::SyntaxConflict(
                                            "COMMIT/ROLLBACK is not allowed inside a DO block within an explicit transaction".to_string(),
                                        ),
                                    ));
                                } else {
                                    if !is_cond {
                                        let _ = preview_state.apply(&m, None);
                                        if !and_chain {
                                            let _ = preview_state
                                                .apply(&Mutation::BeginTransaction, None);
                                        }
                                    }
                                    stmt_muts.push(m);
                                }
                            }
                            super::do_block::ExtractedDoKind::UnsafeDynamicExecute { detail } => {
                                stmt_muts.push(Mutation::Opaque(
                                    crate::_internal::analysis::mutations::OpaqueMutation::DynamicExecuteConcatenation {
                                        detail,
                                    },
                                ));
                            }
                            super::do_block::ExtractedDoKind::Stmt(inner_stmt) => {
                                // In PL/pgSQL, `SELECT ... INTO var` assigns to a local variable
                                // rather than creating a table; only inspect it for pg_sleep calls.
                                if matches!(&inner_stmt, squawk_syntax::ast::Stmt::SelectInto(_)) {
                                    if let Some(sleep_fact) =
                                        AstVisitor::extract_sleep_in_syntax(inner_stmt.syntax())
                                    {
                                        stmt_muts
                                            .extend(Resolver::resolve(&sleep_fact, &preview_state));
                                    }
                                } else {
                                    if let Some(fact) = AstVisitor::extract(&inner_stmt) {
                                        let resolved = Resolver::resolve(&fact, &preview_state);
                                        let subject =
                                            resolved.iter().find_map(|m| m.primary_object());
                                        for m in resolved {
                                            // PostgreSQL rejects COMMIT/ROLLBACK inside a DO block
                                            // when entered from an explicit outer transaction.
                                            if outer_in_tx
                                                && matches!(
                                                    m,
                                                    Mutation::CommitTransaction
                                                        | Mutation::RollbackTransaction
                                                        | Mutation::CommitAndChain
                                                        | Mutation::RollbackAndChain
                                                )
                                            {
                                                stmt_muts.push(Mutation::Opaque(
                                                    crate::_internal::analysis::mutations::OpaqueMutation::SyntaxConflict(
                                                        "COMMIT/ROLLBACK is not allowed inside a DO block within an explicit transaction".to_string(),
                                                    ),
                                                ));
                                                continue;
                                            }
                                            if !is_cond {
                                                let _ = preview_state.apply(&m, None);
                                                if !outer_in_tx
                                                    && matches!(
                                                        m,
                                                        Mutation::CommitTransaction
                                                            | Mutation::RollbackTransaction
                                                    )
                                                {
                                                    let _ = preview_state
                                                        .apply(&Mutation::BeginTransaction, None);
                                                }
                                            }
                                            stmt_muts.push(m);
                                        }
                                        if needs_timeout_check(&inner_stmt, &stmt_muts) {
                                            stmt_muts.push(Mutation::CheckTimeouts {
                                                subject,
                                                acquires_access_exclusive: false,
                                            });
                                        }
                                    }
                                    if AstVisitor::stmt_executes_embedded_sleep(&inner_stmt)
                                        && let Some(sleep_fact) =
                                            AstVisitor::extract_sleep_in_syntax(inner_stmt.syntax())
                                    {
                                        stmt_muts
                                            .extend(Resolver::resolve(&sleep_fact, &preview_state));
                                    }
                                }
                            }
                        }
                        if stmt_muts.is_empty() {
                            continue;
                        }
                        let (compound_targets, compound_mixed_targets) =
                            compute_compound_alter_targets(&stmt_muts);
                        let len = stmt_muts.len();
                        for (idx, m) in stmt_muts.into_iter().enumerate() {
                            let is_tx_end = !outer_in_tx
                                && !is_cond
                                && matches!(
                                    m,
                                    Mutation::CommitTransaction | Mutation::RollbackTransaction
                                );
                            let is_inner_commit = !outer_in_tx
                                && !is_cond
                                && matches!(
                                    m,
                                    Mutation::CommitTransaction | Mutation::CommitAndChain
                                );
                            inner_mutations.push((
                                m,
                                DoMutationMeta {
                                    is_conditional: is_cond,
                                    conditional_group_start: is_cond && idx == 0,
                                    conditional_group_end: is_cond && idx + 1 == len,
                                    handler_for_scope: item.handler_for_scope,
                                    exception_scopes: item.exception_scopes.clone(),
                                    is_synthetic_outer_commit: false,
                                    inner_stmt_start: idx == 0,
                                    is_inner_tx_commit: is_inner_commit,
                                    source_range: item_range,
                                    compound_alter_targets: compound_targets.clone(),
                                    compound_alter_mixed_targets: compound_mixed_targets.clone(),
                                },
                            ));
                            // PostgreSQL automatically starts a replacement transaction
                            // after an inner COMMIT/ROLLBACK in a top-level DO block.
                            if is_tx_end {
                                inner_mutations
                                    .push((Mutation::BeginTransaction, DoMutationMeta::plain()));
                            }
                        }
                    }
                    if is_benign_only_do {
                        ms.clear();
                        do_mutation_meta.clear();
                    } else if !inner_mutations.is_empty() {
                        if !outer_in_tx {
                            ms.push(Mutation::BeginTransaction);
                            do_mutation_meta.push(DoMutationMeta::plain());
                            for (m, meta) in inner_mutations {
                                ms.push(m);
                                do_mutation_meta.push(meta);
                            }
                            ms.push(Mutation::CommitTransaction);
                            let mut commit_meta = DoMutationMeta::plain();
                            commit_meta.is_synthetic_outer_commit = true;
                            do_mutation_meta.push(commit_meta);
                        } else {
                            for (m, meta) in inner_mutations {
                                ms.push(m);
                                do_mutation_meta.push(meta);
                            }
                        }
                    }
                }
                ms
            } else {
                let mut ms = match AstVisitor::extract(&stmt) {
                    Some(fact) => Resolver::resolve(&fact, state),
                    None => {
                        let mut fallback = Vec::new();
                        let casts = AstVisitor::extract_literal_type_casts(stmt.syntax());
                        if !casts.is_empty() {
                            fallback.push(Mutation::CheckTxEnumCasts(casts));
                        }
                        fallback.push(Mutation::Opaque(
                            crate::_internal::analysis::mutations::OpaqueMutation::UnsupportedStatement,
                        ));
                        fallback
                    }
                };
                if AstVisitor::stmt_executes_embedded_sleep(&stmt)
                    && let Some(sleep_fact) = AstVisitor::extract_sleep_in_syntax(stmt.syntax())
                {
                    ms.extend(Resolver::resolve(&sleep_fact, state));
                }
                ms
            };
            if needs_timeout_check(&stmt, &mutations) {
                // Name the object the statement acts on. Diagnostic mutations
                // have no subject, so they are never mistaken for one.
                let subject = mutations.iter().find_map(|m| m.primary_object());
                mutations.push(Mutation::CheckTimeouts {
                    subject,
                    acquires_access_exclusive: false,
                });
                if !do_mutation_meta.is_empty() {
                    do_mutation_meta.push(DoMutationMeta::plain());
                }
            }
            let started_in_transaction = state.in_transaction();
            let transaction_control = mutations.iter().any(is_transaction_control);
            let force_full = self.force_full_statement_checkpoint();
            let mut statement_checkpoint =
                StatementCheckpoint::capture(state, &mutations, force_full, transaction_control);
            let mut statement_failed = false;
            let mut prev_statement_seq = state.local.current_statement_seq;
            state.local.current_statement_seq = state.local.current_statement_seq.saturating_add(1);
            state.local.compound_alter_access_exclusive_targets.clear();
            state.local.compound_alter_mixed_lock_targets.clear();
            state.local.statement_dml_targets.clear();
            if !matches!(&stmt, squawk_syntax::ast::Stmt::Do(_)) {
                let (ae_targets, mixed_targets) = compute_compound_alter_targets(&mutations);
                state.local.compound_alter_access_exclusive_targets = ae_targets;
                state.local.compound_alter_mixed_lock_targets = mixed_targets;
            }

            let saved_embedded_role = embedded_schema_ctx.as_ref().map(|_| {
                (
                    state.local.current_role.clone(),
                    state.local.current_role_known,
                )
            });
            let mut embedded_ctx_active = false;
            let mut conditional_checkpoint: Option<StatementCheckpoint> = None;
            let mut skip_conditional_group = false;
            let mut skip_until_exception_scope: Option<usize> = None;
            let mut active_exception_handler_scope: Option<usize> = None;
            let mut exception_checkpoints: Vec<(usize, StatementCheckpoint)> = Vec::new();
            let mut cond_group_violations_len: usize = 0;
            let mut cond_group_warned_keys: HashSet<String> = HashSet::new();
            let mut stmt_acquires_access_exclusive = false;
            let mut stmt_has_session_private_only = false;
            let mut stmt_has_non_session_private = false;
            for (mutation_idx, mut mutation) in mutations.into_iter().enumerate() {
                let meta_handler_for_scope = do_mutation_meta
                    .get(mutation_idx)
                    .and_then(|m| m.handler_for_scope);
                let meta_exception_scopes: &[usize] = do_mutation_meta
                    .get(mutation_idx)
                    .map_or(&[], |m| m.exception_scopes.as_slice());
                let meta_is_synthetic_outer_commit = do_mutation_meta
                    .get(mutation_idx)
                    .is_some_and(|m| m.is_synthetic_outer_commit);
                let meta_is_inner_commit = do_mutation_meta
                    .get(mutation_idx)
                    .is_some_and(|m| m.is_inner_tx_commit);
                let meta_source_range = do_mutation_meta
                    .get(mutation_idx)
                    .and_then(|m| m.source_range);
                if let Some(target_scope) = skip_until_exception_scope {
                    if meta_handler_for_scope == Some(target_scope) {
                        skip_until_exception_scope = None;
                        active_exception_handler_scope = Some(target_scope);
                    } else if !meta_is_synthetic_outer_commit {
                        continue;
                    }
                }
                if active_exception_handler_scope.is_some()
                    && meta_handler_for_scope != active_exception_handler_scope
                {
                    active_exception_handler_scope = None;
                }
                let in_triggered_handler = active_exception_handler_scope.is_some()
                    && meta_handler_for_scope == active_exception_handler_scope;
                let meta_is_cond = !in_triggered_handler
                    && do_mutation_meta
                        .get(mutation_idx)
                        .is_some_and(|m| m.is_conditional);
                let meta_cond_start = !in_triggered_handler
                    && do_mutation_meta
                        .get(mutation_idx)
                        .is_some_and(|m| m.conditional_group_start);
                let meta_cond_end = !in_triggered_handler
                    && do_mutation_meta
                        .get(mutation_idx)
                        .is_some_and(|m| m.conditional_group_end);
                // Maintain per-block exception checkpoints so nested BEGIN..EXCEPTION
                // rollback only reverts work inside the failing block.
                while let Some((top_scope, _)) = exception_checkpoints.last() {
                    if meta_exception_scopes.contains(top_scope) {
                        break;
                    }
                    exception_checkpoints.pop();
                }
                for &scope_id in meta_exception_scopes {
                    if !exception_checkpoints.iter().any(|(id, _)| *id == scope_id) {
                        exception_checkpoints.push((
                            scope_id,
                            StatementCheckpoint::capture(state, &[], true, true),
                        ));
                    }
                }
                if let Some(meta) = do_mutation_meta.get(mutation_idx) {
                    state.local.compound_alter_access_exclusive_targets =
                        meta.compound_alter_targets.clone();
                    state.local.compound_alter_mixed_lock_targets =
                        meta.compound_alter_mixed_targets.clone();
                    if meta.inner_stmt_start {
                        stmt_acquires_access_exclusive = false;
                        stmt_has_session_private_only = false;
                        stmt_has_non_session_private = false;
                        state.local.current_statement_seq =
                            state.local.current_statement_seq.saturating_add(1);
                    }
                }
                if meta_cond_start {
                    skip_conditional_group = false;
                    stmt_acquires_access_exclusive = false;
                    stmt_has_session_private_only = false;
                    stmt_has_non_session_private = false;
                    cond_group_violations_len = statement_violations.len();
                    cond_group_warned_keys = statement_warned_keys.clone();
                    conditional_checkpoint =
                        Some(StatementCheckpoint::capture(state, &[], true, true));
                }
                if skip_conditional_group && meta_is_cond {
                    if meta_cond_end {
                        skip_conditional_group = false;
                    }
                    continue;
                }
                let pre_cascade = match &mutation {
                    Mutation::DropTable(d) if d.cascade => {
                        Some(state.cascade_for_relations(&d.ids))
                    }
                    _ => None,
                };

                #[cfg(not(test))]
                let reads =
                    pre_state_footprint::for_mutation(state, &mutation, pre_cascade.as_ref());
                #[cfg(test)]
                let reads = match self.pre_state_mode {
                    PreStateCaptureMode::Selective => {
                        pre_state_footprint::for_mutation(state, &mutation, pre_cascade.as_ref())
                    }
                    PreStateCaptureMode::Full => PreStateReadSet::full(),
                };
                if let Mutation::CheckTimeouts {
                    acquires_access_exclusive,
                    ..
                } = &mut mutation
                {
                    let skip_session_private =
                        stmt_has_session_private_only && !stmt_has_non_session_private;
                    *acquires_access_exclusive = stmt_acquires_access_exclusive;
                    stmt_acquires_access_exclusive = false;
                    stmt_has_session_private_only = false;
                    stmt_has_non_session_private = false;
                    if skip_session_private {
                        continue;
                    }
                }
                state.capture_pre_state_into(&mut pre_state, &reads);
                let result = state.apply(&mutation, pre_cascade.as_ref());
                if result == crate::_internal::analysis::state::MutationResult::Applied {
                    match &mutation {
                        Mutation::BeginTransaction => stmt_tx_events.push((0, None)),
                        Mutation::Savepoint(sp) => stmt_tx_events.push((1, Some(sp.name.clone()))),
                        Mutation::ReleaseSavepoint(rel) => {
                            stmt_tx_events.push((2, Some(rel.name.clone())))
                        }
                        Mutation::CommitTransaction => stmt_tx_events.push((3, None)),
                        Mutation::CommitAndChain => stmt_tx_events.push((4, None)),
                        Mutation::RollbackToSavepoint(rb) => {
                            stmt_tx_events.push((5, Some(rb.name.clone())))
                        }
                        Mutation::RollbackTransaction => stmt_tx_events.push((6, None)),
                        Mutation::RollbackAndChain => stmt_tx_events.push((7, None)),
                        _ => {}
                    }
                }
                if !matches!(mutation, Mutation::CheckTimeouts { .. })
                    // PostgreSQL acquires the ALTER TABLE lock before evaluating IF [NOT] EXISTS
                    // subcommands on an existing table, but skips absent ALTER TABLE IF EXISTS targets.
                    && (!result.is_noop()
                        || matches!(
                            &mutation,
                            Mutation::AlterTable(alter) if pre_state.relations.contains_key(&alter.id)
                        ))
                    && !result.is_conflict()
                    && result != crate::_internal::analysis::state::MutationResult::NotExecuted
                    && crate::_internal::rules::locks::acquires_access_exclusive(
                        &mutation, &pre_state, state,
                    )
                {
                    stmt_acquires_access_exclusive = true;
                }
                if !matches!(mutation, Mutation::CheckTimeouts { .. })
                    && !is_transaction_control(&mutation)
                    && !result.is_conflict()
                    && result != crate::_internal::analysis::state::MutationResult::NotExecuted
                {
                    if crate::_internal::rules::locks::mutation_targets_only_session_private(
                        &mutation, &pre_state, state,
                    ) {
                        stmt_has_session_private_only = true;
                    } else {
                        stmt_has_non_session_private = true;
                    }
                }

                statement_failed = matches!(
                    result,
                    crate::_internal::analysis::state::MutationResult::Conflict(_)
                );
                if statement_failed {
                    stmt_acquires_access_exclusive = false;
                    stmt_has_session_private_only = false;
                    stmt_has_non_session_private = false;
                    if meta_is_cond {
                        if let Some(mut cp) = conditional_checkpoint.take()
                            && let Err(error) = cp.restore(state)
                        {
                            return Err(vec![format!(
                                "failed to restore conditional DO branch state: {error}"
                            )]);
                        }
                        // Discard earlier risk findings emitted by the aborted compound
                        // statement inside this speculative DO branch and clear any
                        // subtransaction abort set by the speculative failure.
                        state.local.transaction_aborted = false;
                        statement_violations.truncate(cond_group_violations_len);
                        statement_warned_keys = cond_group_warned_keys.clone();
                        statement_failed = false;
                        skip_conditional_group = !meta_cond_end;
                        continue;
                    }
                    let catching_scope = meta_exception_scopes.last().copied();
                    let transaction_aborted = state.transaction_is_aborted();
                    if let Some(scope_id) = catching_scope {
                        let mut scope_cp = None;
                        while let Some((id, cp)) = exception_checkpoints.pop() {
                            if id == scope_id {
                                scope_cp = Some(cp);
                                break;
                            }
                        }
                        if let Some(mut cp) = scope_cp {
                            if let Err(error) = cp.restore(state) {
                                return Err(vec![format!(
                                    "failed to restore DO exception subtransaction: {error}"
                                )]);
                            }
                        } else if let Err(error) = statement_checkpoint.restore(state) {
                            return Err(vec![format!(
                                "failed to restore PostgreSQL statement atomicity: {error}"
                            )]);
                        }
                        state.local.transaction_aborted = false;
                    } else {
                        if let Err(error) = statement_checkpoint.restore(state) {
                            return Err(vec![format!(
                                "failed to restore PostgreSQL statement atomicity: {error}"
                            )]);
                        }
                        state.local.current_statement_seq = prev_statement_seq;
                        if transaction_aborted && state.in_transaction() {
                            state.mark_transaction_aborted();
                        }
                        if matches!(&stmt, squawk_syntax::ast::Stmt::Do(_)) {
                            let _ = state.apply(
                                &Mutation::Opaque(
                                    crate::_internal::analysis::mutations::OpaqueMutation::DoBlock,
                                ),
                                None,
                            );
                        }
                        statement_violations.clear();
                        statement_warned_keys.clear();
                    }
                }

                if result == crate::_internal::analysis::state::MutationResult::NotExecuted {
                    if state.transaction_is_aborted() {
                        state.taint(EvidenceCode::TransactionAborted, EvidenceScope::Chain);
                        for rule in &self.rules {
                            let inline_range = stmt_ignores
                                .get(rule.id())
                                .or_else(|| file_ignores.get(rule.id()))
                                .copied();
                            if let Some(directive_range) = inline_range {
                                if !self.config.allow_inline_suppressions {
                                    Self::record_inline_suppression_disabled(
                                        rule.id(),
                                        directive_range,
                                        stmt_text,
                                        &warned_keys,
                                        &mut statement_warned_keys,
                                        &mut statement_violations,
                                    );
                                }
                                continue;
                            }
                            if !crate::_internal::rules::registry::is_rule_enabled_by_id(
                                &self.config,
                                rule.id(),
                            ) || !rule.is_relevant_to(&mutation)
                            {
                                continue;
                            }
                            state.record_not_evaluated(
                                crate::_internal::report::violations::NotEvaluated {
                                    rule_id: rule.id(),
                                    tier: rule.default_tier(),
                                    cause: EvidenceCode::TransactionAborted,
                                    sql: Some(stmt_text.trim().to_string()),
                                    recipe:
                                        crate::_internal::report::violations::NotEvaluated::recipe_with_scope(
                                            EvidenceCode::TransactionAborted,
                                            &[],
                                            None,
                                        ),
                                    missing_schemas: Vec::new(),
                                },
                            );
                        }
                    }
                    continue;
                }

                let transition =
                    TransitionRecord::new(&mutation, &result, &pre_state, pre_cascade.as_ref());
                let mut unresolved_context: Option<(Vec<String>, String)> = None;

                for rule in &self.rules {
                    let inline_range = stmt_ignores
                        .get(rule.id())
                        .or_else(|| file_ignores.get(rule.id()))
                        .copied();

                    if let Some(directive_range) = inline_range {
                        if !self.config.allow_inline_suppressions {
                            Self::record_inline_suppression_disabled(
                                rule.id(),
                                directive_range,
                                stmt_text,
                                &warned_keys,
                                &mut statement_warned_keys,
                                &mut statement_violations,
                            );
                        }
                        // The rule was suppressed, so it must not run. With
                        // enforcement enabled the configuration finding still
                        // fails the build.
                        continue;
                    }

                    if !crate::_internal::rules::registry::is_rule_enabled_by_id(
                        &self.config,
                        rule.id(),
                    ) {
                        continue;
                    }

                    if let Some(cause) = result.unresolved_cause()
                        && !rule.evaluates_when_unresolved(&transition)
                    {
                        if !rule.is_relevant_to(&mutation) {
                            continue;
                        }
                        let (missing_schemas, recipe) =
                            unresolved_context.get_or_insert_with(|| {
                                let mut missing_schemas = state.external_referenced_schemas();
                                if let Some((_, obj_name)) = mutation.primary_object()
                                    && let Some(schema) =
                                        state.baseline_scope_omits_displayed_object(&obj_name)
                                    && !missing_schemas.iter().any(|s| s == schema)
                                {
                                    missing_schemas.push(schema.to_string());
                                }

                                let configured_or_synced_scope =
                                    self.config.schema_scope().map(|s| s.to_vec()).or_else(|| {
                                        state
                                            .baseline_schemas
                                            .as_ref()
                                            .map(|s| s.iter().cloned().collect::<Vec<_>>())
                                    });

                                let recipe =
                                    crate::_internal::report::violations::NotEvaluated::recipe_with_scope(
                                        cause,
                                        &missing_schemas,
                                        configured_or_synced_scope.as_deref(),
                                    );
                                (missing_schemas, recipe)
                            });

                        state.record_not_evaluated(
                            crate::_internal::report::violations::NotEvaluated {
                                rule_id: rule.id(),
                                tier: rule.default_tier(),
                                cause,
                                sql: Some(stmt_text.trim().to_string()),
                                recipe: recipe.clone(),
                                missing_schemas: missing_schemas.clone(),
                            },
                        );
                        continue;
                    }

                    let rule_context =
                        RuleContext::from_transition(transition, state, &self.config);
                    let violations = rule.evaluate(&rule_context);
                    let coverage_gap = rule.not_evaluated_cause(&rule_context);
                    debug_assert!(
                        (violations.is_empty() && coverage_gap.is_none())
                            || rule.is_relevant_to(&mutation),
                        "rule {} produced output for mutation {:?} despite is_relevant_to() == false",
                        rule.id(),
                        std::mem::discriminant(&mutation),
                    );

                    // A capability is relevant only when this rule actually
                    // produces a finding for the current mutation. Recording
                    // it for every unrelated statement would taint an
                    // otherwise exact chain (for example, DROP DATABASE does
                    // not need relation statistics).
                    if !violations.is_empty() || coverage_gap.is_some() {
                        for capability in rule.required_capabilities() {
                            if !capability.available_for(state, &mutation, &pre_state) {
                                let code = if state.baseline_is_available() {
                                    capability.evidence_code()
                                } else {
                                    crate::_internal::analysis::evidence::EvidenceCode::BaselineUnavailable
                                };
                                state.taint(
                                    code,
                                    crate::_internal::analysis::evidence::EvidenceScope::Statement,
                                );
                            }
                        }
                    }

                    for v in violations {
                        if let Some(key) = &v.dedup_key {
                            if warned_keys.contains(key)
                                || !statement_warned_keys.insert(key.clone())
                            {
                                continue;
                            }
                            // Once a strict Tier 1 lock-timeout violation has fired in this file,
                            // suppress subsequent Tier 2 lock-timeout findings for weaker locks.
                            if key == "require-lock-timeout:tier1" {
                                statement_warned_keys.insert("require-lock-timeout".to_string());
                            }
                        }
                        let mut v = v;
                        if v.source_range.is_none() {
                            v.source_range = meta_source_range.or_else(|| {
                                Some(*fallback_source_range.get_or_insert_with(|| {
                                    let start = stmt
                                        .syntax()
                                        .descendants_with_tokens()
                                        .filter_map(|element| element.into_token())
                                        .find(|token| {
                                            let text = token.text().trim();
                                            !text.is_empty()
                                                && !text.starts_with("--")
                                                && !text.starts_with("/*")
                                        })
                                        .map(|token| token.text_range().start())
                                        .unwrap_or_else(|| stmt.syntax().text_range().start());
                                    let end = stmt.syntax().text_range().end();
                                    squawk_rowan::TextRange::new(start, end)
                                }))
                            });
                        }
                        if v.sql.is_none() {
                            if let Some(range) = v.source_range {
                                let start = usize::from(range.start());
                                let end = usize::from(range.end());
                                if start < original_sql.len()
                                    && end <= original_sql.len()
                                    && original_sql.is_char_boundary(start)
                                    && original_sql.is_char_boundary(end)
                                {
                                    v.sql = Some(original_sql[start..end].trim().to_string());
                                } else {
                                    v.sql = Some(stmt_text.trim().to_string());
                                }
                            } else {
                                v.sql = Some(stmt_text.trim().to_string());
                            }
                        }
                        // Severity belongs to the rule alone; certainty is
                        // derived per finding from the evidence log.
                        statement_violations.push(v);
                    }

                    if let Some(cause) = coverage_gap {
                        state.record_not_evaluated(
                            crate::_internal::report::violations::NotEvaluated {
                                rule_id: rule.id(),
                                tier: rule.default_tier(),
                                cause,
                                sql: Some(stmt_text.trim().to_string()),
                                recipe: crate::_internal::report::violations::NotEvaluated::recipe_with_scope(
                                    cause,
                                    &[],
                                    None,
                                ),
                                missing_schemas: Vec::new(),
                            },
                        );
                    }
                }

                if statement_failed {
                    if let Some(scope_id) = meta_exception_scopes.last().copied() {
                        // A caught error in a DO block transfers control to the innermost
                        // enclosing EXCEPTION handler (including from a nested handler to
                        // an outer handler).
                        skip_until_exception_scope = Some(scope_id);
                        active_exception_handler_scope = None;
                        statement_failed = false;
                        if !started_in_transaction && !state.in_transaction() {
                            let _ = state.apply(&Mutation::BeginTransaction, None);
                        }
                    } else {
                        break;
                    }
                }
                if !result.is_conflict()
                    && !result.is_noop()
                    && let Mutation::AlterTable(alter) = &mutation
                    && crate::_internal::rules::locks::alter_table_action_rewrites_table(
                        &alter.id,
                        &alter.action,
                        &pre_state,
                        state,
                    )
                {
                    state.local.record_table_rewrite_statement(alter.id.clone());
                }
                if meta_cond_end
                    && let Some(mut cp) = conditional_checkpoint.take()
                    && let Err(error) = cp.restore(state)
                {
                    return Err(vec![format!(
                        "failed to restore speculative DO branch state: {error}"
                    )]);
                }
                if meta_is_inner_commit && !started_in_transaction {
                    // Advance recovery boundary across completed inner COMMIT so a
                    // later error inside the DO block does not roll back durable changes.
                    warned_keys.extend(std::mem::take(&mut statement_warned_keys));
                    all_violations.extend(std::mem::take(&mut statement_violations));
                    statement_checkpoint.finish(state);
                    statement_checkpoint = StatementCheckpoint::capture(state, &[], true, true);
                    prev_statement_seq = state.local.current_statement_seq;
                }
                if mutation_idx == 0
                    && let Some((ref schema_name, ref auth_override)) = embedded_schema_ctx
                {
                    if result != crate::_internal::analysis::state::MutationResult::Applied {
                        // Do not execute embedded elements (e.g. GRANT) under the caller's role
                        // when schema creation was unresolved or a no-op.
                        break;
                    }
                    if let Some((role_name, role_known)) = auth_override {
                        state.local.current_role = role_name.clone();
                        state.local.current_role_known = *role_known;
                        state.refresh_role_sensitive_search_path();
                    }
                    let schema_entry =
                        crate::_internal::analysis::namespace::SearchPathEntry::Schema(
                            schema_name.clone(),
                        );
                    if state.local.search_path.first() != Some(&schema_entry) {
                        state.local.search_path.insert(0, schema_entry);
                    }
                    embedded_ctx_active = true;
                }
            }
            if embedded_ctx_active && let Some((saved_role, saved_role_known)) = saved_embedded_role
            {
                state.local.current_role = saved_role;
                state.local.current_role_known = saved_role_known;
                state.refresh_role_sensitive_search_path();
            }

            state.local.compound_alter_access_exclusive_targets.clear();
            state.local.compound_alter_mixed_lock_targets.clear();
            state.local.statement_dml_targets.clear();
            statement_checkpoint.finish(state);

            if !statement_failed
                && !started_in_transaction
                && !transaction_control
                && !state.in_transaction()
            {
                state.apply_implicit_commit_actions();
            }

            if !self.config.allow_inline_suppressions && !stmt_ignores.is_empty() {
                let mut sorted_stmt_ignores: Vec<_> = stmt_ignores.iter().collect();
                sorted_stmt_ignores.sort_by(|(a_id, a_r), (b_id, b_r)| {
                    a_r.start().cmp(&b_r.start()).then(a_id.cmp(b_id))
                });
                for (rule_id, &range) in sorted_stmt_ignores {
                    Self::record_inline_suppression_disabled(
                        rule_id,
                        range,
                        stmt_text.trim(),
                        &warned_keys,
                        &mut statement_warned_keys,
                        &mut statement_violations,
                    );
                }
            }

            warned_keys.extend(statement_warned_keys);
            all_violations.extend(statement_violations);
            if !statement_failed {
                for (kind, sp_name) in stmt_tx_events {
                    match kind {
                        0 => tx_violation_marks.push((None, all_violations.len())),
                        1 => tx_violation_marks.push((sp_name, all_violations.len())),
                        2 => {
                            if let Some(pos) = tx_violation_marks
                                .iter()
                                .rposition(|(sp, _)| sp.as_deref() == sp_name.as_deref())
                            {
                                tx_violation_marks.truncate(pos);
                            }
                        }
                        3 => tx_violation_marks.clear(),
                        4 => {
                            tx_violation_marks.clear();
                            tx_violation_marks.push((None, all_violations.len()));
                        }
                        5 => {
                            if let Some(pos) = tx_violation_marks
                                .iter()
                                .rposition(|(sp, _)| sp.as_deref() == sp_name.as_deref())
                            {
                                let mark = tx_violation_marks[pos].1;
                                tx_violation_marks.truncate(pos + 1);
                                let mut idx = 0;
                                all_violations.retain(|v| {
                                    let keep = idx < mark
                                        || !matches!(
                                            v.rule_id,
                                            "irreversible-migration"
                                                | "destructive-object-drop"
                                                | "destructive-cascade"
                                                | "disable-autovacuum"
                                        );
                                    if !keep && let Some(key) = &v.dedup_key {
                                        warned_keys.remove(key);
                                    }
                                    idx += 1;
                                    keep
                                });
                            }
                        }
                        6 | 7 => {
                            if let Some(pos) =
                                tx_violation_marks.iter().rposition(|(sp, _)| sp.is_none())
                            {
                                let mark = tx_violation_marks[pos].1;
                                tx_violation_marks.truncate(pos);
                                let mut idx = 0;
                                all_violations.retain(|v| {
                                    let keep = idx < mark
                                        || !matches!(
                                            v.rule_id,
                                            "irreversible-migration"
                                                | "destructive-object-drop"
                                                | "destructive-cascade"
                                                | "disable-autovacuum"
                                        );
                                    if !keep && let Some(key) = &v.dedup_key {
                                        warned_keys.remove(key);
                                    }
                                    idx += 1;
                                    keep
                                });
                            }
                            if kind == 7 {
                                tx_violation_marks.push((None, all_violations.len()));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        if !self.config.allow_inline_suppressions && !file_ignores.is_empty() {
            let mut sorted_file_ignores: Vec<_> = file_ignores.iter().collect();
            sorted_file_ignores.sort_by(|(a_id, a_r), (b_id, b_r)| {
                a_r.start().cmp(&b_r.start()).then(a_id.cmp(b_id))
            });
            let mut file_warned = HashSet::new();
            for (rule_id, &range) in sorted_file_ignores {
                Self::record_inline_suppression_disabled(
                    rule_id,
                    range,
                    "",
                    &warned_keys,
                    &mut file_warned,
                    &mut all_violations,
                );
            }
            warned_keys.extend(file_warned);
        }

        if opened_implicit_tx && state.in_transaction() {
            let commit_mutation = Mutation::CommitTransaction;
            let pre_commit_state = PreState::default();
            let commit_result = state.apply(&commit_mutation, None);
            let transition =
                TransitionRecord::new(&commit_mutation, &commit_result, &pre_commit_state, None);
            let context = RuleContext::from_transition(transition, state, &self.config);
            for rule in &self.rules {
                if !crate::_internal::rules::registry::is_rule_enabled_by_id(
                    &self.config,
                    rule.id(),
                ) || !rule.is_relevant_to(&commit_mutation)
                {
                    continue;
                }
                for mut v in rule.evaluate(&context) {
                    if let Some(key) = &v.dedup_key
                        && !warned_keys.insert(key.clone())
                    {
                        continue;
                    }
                    if file_ignores.contains_key(v.rule_id) && self.config.allow_inline_suppressions
                    {
                        continue;
                    }
                    if v.sql.is_none() {
                        v.sql = Some("COMMIT".to_string());
                    }
                    all_violations.push(v);
                }
            }
        }
        state.reset_implicit_tx_read_only();

        state.set_evidence_location(None);
        Ok(all_violations)
    }

    fn source_location(
        filename: &str,
        line_index: &LineIndex<'_>,
        source_range: Option<squawk_rowan::TextRange>,
    ) -> Option<SourceLocation> {
        let (line, column) = line_index.location(usize::from(source_range?.start()))?;
        Some(SourceLocation {
            file: filename.to_string(),
            line,
            column,
        })
    }

    /// Pre-process SQL to handle EXECUTE '...' which Squawk's parser does not
    /// recognize (top-level EXECUTE expects a prepared-statement name, not a
    /// string literal). Rewriting to DO lets the parser produce a proper
    /// DoBlock node. Keep the replacement byte-for-byte the same length so
    /// source ranges still point into the original migration text.
    ///
    /// The scan is lexical rather than line-based so string literals, quoted
    /// identifiers, dollar-quoted bodies, and comments cannot be mistaken for
    /// statement starts.
    pub(crate) fn normalize_execute<'a>(sql: &'a str) -> std::borrow::Cow<'a, str> {
        let bytes = sql.as_bytes();
        let mut index = 0;
        let mut at_statement_start = true;
        let mut rewrite_offsets = Vec::new();
        let mut alter_stats_if_exists_spans = Vec::new();
        let mut create_lang_modifier_spans = Vec::new();
        let mut spoofed_marker_offsets = Vec::new();

        while index < bytes.len() {
            match bytes[index] {
                b'\'' => {
                    index = skip_quoted_string(bytes, index);
                    at_statement_start = false;
                }
                b'"' => {
                    index = skip_quoted_identifier(bytes, index);
                    at_statement_start = false;
                }
                b'-' if bytes.get(index + 1) == Some(&b'-') => {
                    index = skip_line_comment(bytes, index);
                }
                b'/' if bytes.get(index + 1) == Some(&b'*') => {
                    if bytes.get(index..index + 6) == Some(b"/*\x1fE*/")
                        || bytes.get(index..index + 6) == Some(b"/*\x1fT*/")
                    {
                        spoofed_marker_offsets.push(index);
                    }
                    index = skip_block_comment(bytes, index);
                }
                b'$' if !preceded_by_identifier(bytes, index) => {
                    if let Some(end) = dollar_quote_end(bytes, index) {
                        index = end;
                        at_statement_start = false;
                    } else {
                        index += 1;
                        at_statement_start = false;
                    }
                }
                b';' => {
                    index += 1;
                    at_statement_start = true;
                }
                byte if byte.is_ascii_whitespace() => index += 1,
                _ => {
                    if at_statement_start {
                        if starts_with_keyword(bytes, index, b"EXECUTE")
                            && next_token_is_string(bytes, index + b"EXECUTE".len())
                        {
                            rewrite_offsets.push(index);
                        } else if let Some(span) = alter_statistics_if_exists_span(bytes, index) {
                            alter_stats_if_exists_spans.push(span);
                        } else if let Some(span) = create_language_modifier_span(bytes, index) {
                            create_lang_modifier_spans.push(span);
                        }
                    }
                    index += 1;
                    at_statement_start = false;
                }
            }
        }

        if rewrite_offsets.is_empty()
            && alter_stats_if_exists_spans.is_empty()
            && create_lang_modifier_spans.is_empty()
            && spoofed_marker_offsets.is_empty()
        {
            return std::borrow::Cow::Borrowed(sql);
        }

        let mut mutated = bytes.to_vec();
        for idx in spoofed_marker_offsets {
            mutated[idx + 2] = b'_';
        }
        for offset in rewrite_offsets {
            mutated[offset..offset + b"EXECUTE".len()].copy_from_slice(b"DO     ");
        }
        for (if_pos, exists_pos) in alter_stats_if_exists_spans {
            mutated[if_pos..if_pos + 2].copy_from_slice(b"  ");
            mutated[exists_pos..exists_pos + 6].copy_from_slice(b"/*\x1fE*/");
        }
        for (trusted_pos, procedural_pos) in create_lang_modifier_spans {
            if let Some(pos) = trusted_pos {
                mutated[pos..pos + 7].copy_from_slice(b"/*\x1fT*/ ");
            }
            if let Some(pos) = procedural_pos {
                mutated[pos..pos + 10].copy_from_slice(b"          ");
            }
        }
        std::borrow::Cow::Owned(
            String::from_utf8(mutated)
                .expect("normalization replaces ASCII bytes with ASCII bytes"),
        )
    }

    fn record_inline_suppression_disabled(
        rule_id: &str,
        directive_range: squawk_rowan::TextRange,
        stmt_text: &str,
        warned_keys: &HashSet<String>,
        statement_warned_keys: &mut HashSet<String>,
        statement_violations: &mut Vec<Violation>,
    ) {
        let key = format!(
            "inline-suppression-disabled:{rule_id}:{}",
            usize::from(directive_range.start())
        );
        if warned_keys.contains(&key) || !statement_warned_keys.insert(key.clone()) {
            return;
        }
        statement_violations.push(Violation {
            source_range: Some(directive_range),
            rule_id: "inline-suppression-disabled",
            object_kind: crate::_internal::report::violations::ObjectKind::Unknown,
            object_name: String::new(),
            tier: crate::_internal::report::violations::ViolationTier::Tier1,
            reason: format!(
                "Inline suppression of rule '{rule_id}' is not allowed by configuration"
            ),
            recipe: "Remove the inline directive. To bypass a rule, explicitly disable it in safe-migrate.toml.",
            dedup_key: Some(key),
            sql: Some(stmt_text.trim().to_string()),
        });
    }

    /// Scans a comment for `safe-migrate: ignore-file(...)` and
    /// `safe-migrate: ignore(...)` directives.
    fn parse_directives(
        text: &str,
        range: squawk_rowan::TextRange,
        file_ignores: &mut HashMap<String, squawk_rowan::TextRange>,
        stmt_ignores: &mut HashMap<String, squawk_rowan::TextRange>,
    ) {
        let marker = "safe-migrate:";
        let mut pos = 0;

        while let Some(start) = text[pos..].find(marker) {
            let after = text[pos + start + marker.len()..].trim_start();

            if let Some(rest) = after.strip_prefix("ignore-file") {
                let rest = rest.trim_start();
                if let Some(inner) = rest
                    .strip_prefix('(')
                    .and_then(|s| s.find(')').map(|e| &s[..e]))
                {
                    for rule in inner.split(',').map(str::trim).filter(|r| !r.is_empty()) {
                        file_ignores.entry(rule.to_string()).or_insert(range);
                    }
                }
            } else if let Some(rest) = after.strip_prefix("ignore") {
                let rest = rest.trim_start();
                if let Some(inner) = rest
                    .strip_prefix('(')
                    .and_then(|s| s.find(')').map(|e| &s[..e]))
                {
                    for rule in inner.split(',').map(str::trim).filter(|r| !r.is_empty()) {
                        stmt_ignores.entry(rule.to_string()).or_insert(range);
                    }
                }
            }

            pos = pos + start + marker.len();
        }
    }

    /// Returns the first token after leading whitespace, line comments, and
    /// block comments.
    fn strip_sql_leading_comments(s: &str) -> &str {
        let mut pos = 0;
        let bytes = s.as_bytes();
        while pos < bytes.len() {
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos + 1 < bytes.len() && bytes[pos] == b'-' && bytes[pos + 1] == b'-' {
                while pos < bytes.len() && bytes[pos] != b'\n' {
                    pos += 1;
                }
                continue;
            }
            if pos + 1 < bytes.len() && bytes[pos] == b'/' && bytes[pos + 1] == b'*' {
                pos += 2;
                let mut depth: usize = 1;
                while pos + 1 < bytes.len() && depth > 0 {
                    if bytes[pos] == b'/' && bytes[pos + 1] == b'*' {
                        depth += 1;
                        pos += 2;
                    } else if bytes[pos] == b'*' && bytes[pos + 1] == b'/' {
                        depth -= 1;
                        pos += 2;
                    } else {
                        pos += 1;
                    }
                }
                continue;
            }
            break;
        }
        &s[pos..]
    }
}

fn skip_ws_and_comments(bytes: &[u8], mut index: usize) -> usize {
    loop {
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if bytes.get(index) == Some(&b'-') && bytes.get(index + 1) == Some(&b'-') {
            index = skip_line_comment(bytes, index);
            continue;
        }
        if bytes.get(index) == Some(&b'/') && bytes.get(index + 1) == Some(&b'*') {
            index = skip_block_comment(bytes, index);
            continue;
        }
        break;
    }
    index
}

/// Detects `CREATE [TRUSTED] [PROCEDURAL] LANGUAGE` (without `OR REPLACE`) where
/// squawk-parser 2.72's top-level dispatch misses `(CREATE_KW, TRUSTED_KW | PROCEDURAL_KW)`.
/// Returns `(trusted_offset, procedural_offset)` for same-byte-length masking.
fn create_language_modifier_span(
    bytes: &[u8],
    start: usize,
) -> Option<(Option<usize>, Option<usize>)> {
    if !starts_with_keyword(bytes, start, b"CREATE") {
        return None;
    }
    let mut pos = skip_ws_and_comments(bytes, start + b"CREATE".len());
    let mut trusted_pos = None;
    let mut procedural_pos = None;
    if starts_with_keyword(bytes, pos, b"TRUSTED") {
        trusted_pos = Some(pos);
        pos = skip_ws_and_comments(bytes, pos + b"TRUSTED".len());
    }
    if starts_with_keyword(bytes, pos, b"PROCEDURAL") {
        procedural_pos = Some(pos);
        pos = skip_ws_and_comments(bytes, pos + b"PROCEDURAL".len());
    }
    if (trusted_pos.is_some() || procedural_pos.is_some())
        && starts_with_keyword(bytes, pos, b"LANGUAGE")
    {
        Some((trusted_pos, procedural_pos))
    } else {
        None
    }
}

fn alter_statistics_if_exists_span(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    if !starts_with_keyword(bytes, start, b"ALTER") {
        return None;
    }
    let stats_pos = skip_ws_and_comments(bytes, start + b"ALTER".len());
    if !starts_with_keyword(bytes, stats_pos, b"STATISTICS") {
        return None;
    }
    let if_pos = skip_ws_and_comments(bytes, stats_pos + b"STATISTICS".len());
    if !starts_with_keyword(bytes, if_pos, b"IF") {
        return None;
    }
    let exists_pos = skip_ws_and_comments(bytes, if_pos + b"IF".len());
    if !starts_with_keyword(bytes, exists_pos, b"EXISTS") {
        return None;
    }
    Some((if_pos, exists_pos))
}

fn starts_with_keyword(bytes: &[u8], start: usize, word: &[u8]) -> bool {
    let end = start + word.len();
    end <= bytes.len()
        && bytes[start..end].eq_ignore_ascii_case(word)
        && bytes.get(end).is_none_or(|byte| !is_identifier_byte(*byte))
}

/// Reports whether the next SQL token is a string or dollar-quoted literal,
/// skipping whitespace and comments.
fn next_token_is_string(bytes: &[u8], mut index: usize) -> bool {
    loop {
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if bytes.get(index) == Some(&b'-') && bytes.get(index + 1) == Some(&b'-') {
            index = skip_line_comment(bytes, index);
            continue;
        }
        if bytes.get(index) == Some(&b'/') && bytes.get(index + 1) == Some(&b'*') {
            index = skip_block_comment(bytes, index);
            continue;
        }
        break;
    }

    match bytes.get(index) {
        Some(b'\'') => true,
        Some(b'$') => dollar_quote_end(bytes, index).is_some(),
        _ => false,
    }
}

/// Detects top-level `psql` backslash meta-commands (e.g. `\set`, `\i`, `\gexec`,
/// `\!`) outside string literals, dollar-quoted strings, and SQL comments.
/// Ignores `\.` so `COPY ... FROM stdin` data terminators are not flagged.
fn find_psql_meta_command(sql: &str) -> Option<&str> {
    let bytes = sql.as_bytes();
    let mut index = 0;
    let mut at_line_start = true;
    while index < bytes.len() {
        match bytes[index] {
            b' ' | b'\t' => {
                index += 1;
            }
            b'\n' | b'\r' => {
                at_line_start = true;
                index += 1;
            }
            b'-' if bytes.get(index + 1) == Some(&b'-') => {
                index = skip_line_comment(bytes, index);
            }
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                index = skip_block_comment(bytes, index);
                at_line_start = false;
            }
            b'\'' => {
                index = skip_quoted_string(bytes, index);
                at_line_start = false;
            }
            b'"' => {
                index = skip_quoted_identifier(bytes, index);
                at_line_start = false;
            }
            b'$' => {
                if let Some(end) = dollar_quote_end(bytes, index) {
                    index = end;
                    at_line_start = false;
                } else {
                    at_line_start = false;
                    index += 1;
                }
            }
            b'\\' if at_line_start => {
                if let Some(&next) = bytes.get(index + 1)
                    && (next.is_ascii_alphabetic() || next == b'!' || next == b'?')
                {
                    let mut end = index + 2;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                    {
                        end += 1;
                    }
                    return Some(&sql[index..end]);
                }
                at_line_start = false;
                index += 1;
            }
            _ => {
                at_line_start = false;
                index += 1;
            }
        }
    }
    None
}

fn skip_quoted_string(bytes: &[u8], start: usize) -> usize {
    let backslash_escapes = is_escape_string_quote(bytes, start);
    let mut index = start + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' if backslash_escapes => index += 2,
            b'\'' if bytes.get(index + 1) == Some(&b'\'') => index += 2,
            b'\'' => return index + 1,
            _ => index += 1,
        }
    }
    bytes.len()
}

fn is_escape_string_quote(bytes: &[u8], quote: usize) -> bool {
    if quote == 0 {
        return false;
    }
    quote > 0
        && bytes[quote - 1].eq_ignore_ascii_case(&b'E')
        && (quote < 2 || !is_identifier_byte(bytes[quote - 2]))
}

fn skip_quoted_identifier(bytes: &[u8], start: usize) -> usize {
    let mut index = start + 1;
    while index < bytes.len() {
        if bytes[index] == b'"' {
            if bytes.get(index + 1) == Some(&b'"') {
                index += 2;
            } else {
                return index + 1;
            }
        } else {
            index += 1;
        }
    }
    bytes.len()
}

fn skip_line_comment(bytes: &[u8], start: usize) -> usize {
    bytes[start..]
        .iter()
        .position(|byte| *byte == b'\n' || *byte == b'\r')
        .map_or(bytes.len(), |offset| start + offset)
}

fn skip_block_comment(bytes: &[u8], start: usize) -> usize {
    let mut depth = 0usize;
    let mut index = start;
    while index + 1 < bytes.len() {
        if bytes[index] == b'/' && bytes[index + 1] == b'*' {
            depth += 1;
            index += 2;
        } else if bytes[index] == b'*' && bytes[index + 1] == b'/' {
            depth = depth.saturating_sub(1);
            index += 2;
            if depth == 0 {
                return index;
            }
        } else {
            index += 1;
        }
    }
    bytes.len()
}

/// Validates a dollar-quote tag and returns the offset just past its closing
/// delimiter, or the end of input if unterminated.
fn dollar_quote_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'$') {
        return None;
    }
    let mut tag_end = start + 1;
    if bytes.get(tag_end).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    while tag_end < bytes.len() && is_dollar_tag_byte(bytes[tag_end]) {
        tag_end += 1;
    }
    if bytes.get(tag_end) != Some(&b'$') {
        return None;
    }
    let tag = &bytes[start..=tag_end];
    let mut index = tag_end + 1;
    while index + tag.len() <= bytes.len() {
        if &bytes[index..index + tag.len()] == tag {
            return Some(index + tag.len());
        }
        index += 1;
    }
    Some(bytes.len())
}

fn is_dollar_tag_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || !byte.is_ascii()
}

fn preceded_by_identifier(bytes: &[u8], index: usize) -> bool {
    index > 0 && is_identifier_byte(bytes[index - 1])
}

fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$' || !byte.is_ascii()
}

#[cfg(test)]
mod tests {
    use super::SafeMigrateEngine;

    #[test]
    fn normalize_execute_rewrites_statement_after_same_line_statement() {
        let sql = "SELECT 1; EXECUTE 'DROP TABLE x';";
        assert_eq!(
            SafeMigrateEngine::normalize_execute(sql),
            "SELECT 1; DO      'DROP TABLE x';"
        );
    }

    #[test]
    fn normalize_execute_leaves_execute_text_inside_multiline_literal() {
        let sql = "INSERT INTO logs (msg) VALUES ('first line\nEXECUTE ''second line'');";
        assert_eq!(SafeMigrateEngine::normalize_execute(sql), sql);
    }

    #[test]
    fn normalize_execute_leaves_execute_text_inside_comments() {
        let sql = "/*\nEXECUTE 'DROP TABLE x';\n-- EXECUTE 'DROP TABLE y';\n*/\nSELECT 1;";
        assert_eq!(SafeMigrateEngine::normalize_execute(sql), sql);
    }

    #[test]
    fn normalize_execute_rewrites_after_preceding_comment() {
        let sql = "-- leading comment\nEXECUTE 'DROP TABLE x';";
        assert_eq!(
            SafeMigrateEngine::normalize_execute(sql),
            "-- leading comment\nDO      'DROP TABLE x';"
        );
    }

    #[test]
    fn normalize_execute_rewrites_dollar_quoted_body_with_tag() {
        let sql = "EXECUTE $body$SELECT 'EXECUTE ''x'';'$body$;";
        assert_eq!(
            SafeMigrateEngine::normalize_execute(sql),
            "DO      $body$SELECT 'EXECUTE ''x'';'$body$;"
        );
    }

    #[test]
    fn normalize_execute_leaves_prepared_statement_and_identifier_dollars() {
        let sql = "EXECUTE my_plan; SELECT a$b$ FROM t; EXECUTE format('SELECT 1');";
        assert_eq!(SafeMigrateEngine::normalize_execute(sql), sql);
    }

    #[test]
    fn normalize_execute_respects_escape_string_quotes() {
        let sql = "SELECT E'it\\'s; EXECUTE ''x'''; EXECUTE 'DROP TABLE t';";
        assert_eq!(
            SafeMigrateEngine::normalize_execute(sql),
            "SELECT E'it\\'s; EXECUTE ''x'''; DO      'DROP TABLE t';"
        );
    }

    #[test]
    fn normalize_execute_preserves_byte_length_and_non_ascii_text() {
        let sql = "SELECT 'é'; EXECUTE 'DROP TABLE x';";
        let normalized = SafeMigrateEngine::normalize_execute(sql);
        assert_eq!(normalized.len(), sql.len());
        assert_eq!(normalized, "SELECT 'é'; DO      'DROP TABLE x';");
    }

    #[test]
    fn normalize_execute_borrows_when_no_rewrite_needed() {
        let sql = "SELECT 1; INSERT INTO t VALUES ('EXECUTE');";
        let res = SafeMigrateEngine::normalize_execute(sql);
        assert!(matches!(res, std::borrow::Cow::Borrowed(_)));
    }

    #[test]
    fn normalize_execute_owns_when_rewrite_performed() {
        let sql = "EXECUTE 'DROP TABLE x';";
        let res = SafeMigrateEngine::normalize_execute(sql);
        assert!(matches!(res, std::borrow::Cow::Owned(_)));
    }

    #[test]
    fn possibly_slow_stmt_classifies_ddl_and_fk_tables() {
        let classify = |sql: &str| {
            let parsed = super::SourceFile::parse(sql);
            let stmt = parsed
                .tree()
                .stmts()
                .next()
                .expect("test SQL must parse a statement");
            super::possibly_slow_stmt(&stmt)
        };
        assert!(!classify("CREATE TABLE items (id bigint PRIMARY KEY);"));
        assert!(classify(
            "CREATE TABLE orders (id bigint PRIMARY KEY, user_id bigint REFERENCES users(id));"
        ));
        assert!(classify(
            "CREATE TABLE orders (id bigint, user_id bigint, FOREIGN KEY (user_id) REFERENCES users(id));"
        ));
        assert!(classify("ALTER TABLE items ADD COLUMN name text;"));
        assert!(classify("CREATE INDEX idx_items_name ON items (name);"));
        assert!(!classify("SET lock_timeout = '2s';"));
        assert!(!classify("BEGIN;"));
        assert!(!classify("COMMIT;"));
    }
}
