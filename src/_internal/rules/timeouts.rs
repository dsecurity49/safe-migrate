//! Timeout guard rules (`require-lock-timeout` and `require-statement-timeout`).
//!
//! Warns when high-lock DDL runs without an active `SET lock_timeout` or `SET statement_timeout`.

use crate::_internal::analysis::mutations::Mutation;
use crate::_internal::analysis::state::MutationResult;
use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{Rule, RuleContext};

pub(crate) struct RequireLockTimeoutRule;

impl RequireLockTimeoutRule {
    /// The object the timed statement acts on, or an honest unknown.
    fn subject(context: &RuleContext<'_>) -> (ObjectKind, String) {
        match context.mutation() {
            Mutation::CheckTimeouts {
                subject: Some(subject),
                ..
            } => subject.clone(),
            _ => (ObjectKind::Unknown, "unknown statement".to_string()),
        }
    }
}

impl Rule for RequireLockTimeoutRule {
    fn id(&self) -> &'static str {
        "require-lock-timeout"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Set a positive lock_timeout before this operation, or configure it for the intended migration role and run safe-migrate sync again."
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::CheckTimeouts { .. })
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if !matches!(context.mutation(), Mutation::CheckTimeouts { .. })
            || (context.result() != &MutationResult::Applied && !context.result().is_unresolved())
        {
            return Vec::new();
        }
        let subject = Self::subject(context);
        let acquires_access_exclusive = matches!(
            context.mutation(),
            Mutation::CheckTimeouts {
                acquires_access_exclusive: true,
                ..
            }
        );
        let escalated = context.config().strict_lock_timeout() && acquires_access_exclusive;

        let mut reason = match context.state().effective_lock_timeout() {
            None => "No lock_timeout is known from SQL or a synchronized cache.".to_string(),
            Some(0) => "lock_timeout is disabled (0).".to_string(),
            Some(lock_timeout) => match context.state().effective_statement_timeout() {
                Some(statement_timeout)
                    if statement_timeout > 0 && lock_timeout >= statement_timeout =>
                {
                    format!(
                        "lock_timeout ({lock_timeout} ms) is not shorter than statement_timeout ({statement_timeout} ms), so PostgreSQL reaches statement_timeout first."
                    )
                }
                _ => return Vec::new(),
            },
        };
        if escalated {
            reason.push_str(
                " Escalated to Tier 1 by strict_lock_timeout because this statement acquires ACCESS EXCLUSIVE.",
            );
        }

        let tier = if escalated {
            ViolationTier::Tier1
        } else {
            self.default_tier()
        };
        // Keep escalated Tier 1 findings distinct from earlier Tier 2 timeout
        // findings on non-ACCESS EXCLUSIVE statements in the same migration.
        let dedup_key = if escalated {
            format!("{}:tier1", self.id())
        } else {
            self.id().to_string()
        };

        vec![Violation {
            source_range: None,
            rule_id: self.id(),

            object_kind: subject.0,
            object_name: subject.1,
            tier,
            reason,
            recipe: self.recipe(),
            dedup_key: Some(dedup_key),
            sql: None,
        }]
    }
}

pub(crate) struct RequireStatementTimeoutRule;

impl RequireStatementTimeoutRule {
    fn subject(context: &RuleContext<'_>) -> (ObjectKind, String) {
        match context.mutation() {
            Mutation::CheckTimeouts {
                subject: Some(subject),
                ..
            } => subject.clone(),
            _ => (ObjectKind::Unknown, "unknown statement".to_string()),
        }
    }
}

impl Rule for RequireStatementTimeoutRule {
    fn id(&self) -> &'static str {
        "require-statement-timeout"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Set a positive statement_timeout before this operation, or configure it for the intended migration role and run safe-migrate sync again."
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::CheckTimeouts { .. })
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if !matches!(context.mutation(), Mutation::CheckTimeouts { .. })
            || (context.result() != &MutationResult::Applied && !context.result().is_unresolved())
        {
            return Vec::new();
        }
        let subject = Self::subject(context);

        let reason = match context.state().effective_statement_timeout() {
            None => "No statement_timeout is known from SQL or a synchronized cache.".to_string(),
            Some(0) => "statement_timeout is disabled (0).".to_string(),
            Some(_) => return Vec::new(),
        };

        vec![Violation {
            source_range: None,
            rule_id: self.id(),

            object_kind: subject.0,
            object_name: subject.1,
            tier: self.default_tier(),
            reason,
            recipe: self.recipe(),
            dedup_key: Some(self.id().to_string()),
            sql: None,
        }]
    }
}

pub(crate) struct RequireIdleInTransactionTimeoutRule;

impl RequireIdleInTransactionTimeoutRule {
    fn subject(context: &RuleContext<'_>) -> (ObjectKind, String) {
        match context.mutation() {
            Mutation::CheckTimeouts {
                subject: Some(subject),
                ..
            } => subject.clone(),
            _ => (ObjectKind::Unknown, "unknown statement".to_string()),
        }
    }
}

impl Rule for RequireIdleInTransactionTimeoutRule {
    fn id(&self) -> &'static str {
        "require-idle-in-transaction-timeout"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Set a positive idle_in_transaction_session_timeout before running migrations so an abandoned transaction cannot hold DDL locks indefinitely."
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::CheckTimeouts { .. })
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if !matches!(context.mutation(), Mutation::CheckTimeouts { .. })
            || (context.result() != &MutationResult::Applied && !context.result().is_unresolved())
        {
            return Vec::new();
        }
        let reason = match context
            .state()
            .effective_idle_in_transaction_session_timeout()
        {
            None => "No idle_in_transaction_session_timeout is set in this migration.".to_string(),
            Some(0) => "idle_in_transaction_session_timeout is disabled (0).".to_string(),
            Some(_) => return Vec::new(),
        };
        let subject = Self::subject(context);
        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: subject.0,
            object_name: subject.1,
            tier: self.default_tier(),
            reason,
            recipe: self.recipe(),
            dedup_key: Some(self.id().to_string()),
            sql: None,
        }]
    }
}

pub(crate) struct RequireTransactionTimeoutRule;

impl RequireTransactionTimeoutRule {
    fn subject(context: &RuleContext<'_>) -> (ObjectKind, String) {
        match context.mutation() {
            Mutation::CheckTimeouts {
                subject: Some(subject),
                ..
            } => subject.clone(),
            _ => (ObjectKind::Unknown, "unknown statement".to_string()),
        }
    }
}

impl Rule for RequireTransactionTimeoutRule {
    fn id(&self) -> &'static str {
        "require-transaction-timeout"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "On PostgreSQL 17+, set a positive transaction_timeout before running migrations to cap total transaction duration."
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::CheckTimeouts { .. })
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if !matches!(context.mutation(), Mutation::CheckTimeouts { .. })
            || (context.result() != &MutationResult::Applied && !context.result().is_unresolved())
        {
            return Vec::new();
        }
        if !context
            .state()
            .pg_version()
            .num()
            .is_some_and(|v| v >= 170_000)
        {
            return Vec::new();
        }
        let reason = match context.state().effective_transaction_timeout() {
            None => "No transaction_timeout is set in this migration (PostgreSQL 17+).".to_string(),
            Some(0) => "transaction_timeout is disabled (0).".to_string(),
            Some(_) => return Vec::new(),
        };
        let subject = Self::subject(context);
        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: subject.0,
            object_name: subject.1,
            tier: self.default_tier(),
            reason,
            recipe: self.recipe(),
            dedup_key: Some(self.id().to_string()),
            sql: None,
        }]
    }
}
