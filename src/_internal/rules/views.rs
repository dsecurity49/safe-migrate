//! Rule `materialized-view-refresh`: warns when `REFRESH MATERIALIZED VIEW` runs without `CONCURRENTLY`,
//! or when `CONCURRENTLY` is requested without a qualifying unique index.

use crate::_internal::analysis::mutations::Mutation;

use crate::_internal::model::relation::Persistence;
use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{BASELINE_STATS_CAPABILITIES, Rule, RuleCapability, RuleContext};

pub(crate) struct MaterializedViewRefreshRule;

impl Rule for MaterializedViewRefreshRule {
    fn id(&self) -> &'static str {
        "blocking-mat-view-refresh"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }
    fn recipe(&self) -> &'static str {
        "Refreshing a materialized view without CONCURRENTLY prevents reading from it during the refresh."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_STATS_CAPABILITIES
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        // Non-concurrent refresh blocks readers regardless of catalog state.
        // CONCURRENTLY refresh requires knowing whether a unique index exists
        // in the catalog, so it remains catalog-dependent when unresolved.
        matches!(
            transition.mutation(),
            Mutation::RefreshMaterializedView(r) if !r.concurrently && !r.with_no_data
        )
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::RefreshMaterializedView(r) if !r.with_no_data)
    }

    /// Evaluates `REFRESH MATERIALIZED VIEW` statements for missing `CONCURRENTLY` or missing unique indexes.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() {
            return Vec::new();
        }
        let mut violations = Vec::new();

        if let Mutation::RefreshMaterializedView(refresh) = context.mutation() {
            if refresh.with_no_data {
                return violations;
            }
            if !refresh.concurrently {
                let baseline_available = context.state().baseline_is_available();
                let (is_temp, is_stale, baseline_missing, rows) =
                    match context.pre_state().relations.get(&refresh.id) {
                        Some(rel) => {
                            let stale = rel.is_stale()
                                && context.state().baseline_relation_is_known(&refresh.id);
                            (
                                rel.persistence == Persistence::Temporary,
                                stale,
                                false,
                                rel.estimated_rows.unwrap_or(context.config().default_rows),
                            )
                        }
                        None => (
                            false,
                            context.state().baseline_covers_object(&refresh.id),
                            !baseline_available,
                            context.config().default_rows,
                        ),
                    };

                if is_temp {
                    return violations;
                }

                if is_stale {
                    let key = format!("{}_stale_{}", self.id(), refresh.id);
                    violations.push(Violation { source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::MaterializedView,
                        object_name: refresh.id.to_string(),
                        tier: ViolationTier::Tier2,
                        reason: format!("Materialized view {} statistics are stale. Lock evaluations may be inaccurate.", refresh.id),
                        recipe: "Run ANALYZE to ensure accurate row estimates.",
                        dedup_key: Some(key),
                                    sql: None,

                    });
                }

                let source_max_rows = context
                    .state()
                    .local
                    .graph
                    .view_referenced_relations(&refresh.id)
                    .into_iter()
                    .filter_map(|ref_id| {
                        context
                            .pre_state()
                            .relations
                            .get(&ref_id)
                            .and_then(|r| context.state().effective_estimated_rows(&ref_id, r))
                    })
                    .max()
                    .unwrap_or(0);
                let effective_rows = rows.max(source_max_rows);

                let tier1_threshold = context.config().rule_tier1_threshold(self.id());
                let tier2_threshold = context.config().rule_tier2_threshold(self.id());

                let tier = if effective_rows >= tier1_threshold {
                    ViolationTier::Tier1
                } else if effective_rows >= tier2_threshold {
                    ViolationTier::Tier2
                } else {
                    ViolationTier::Tier3
                };

                if tier != ViolationTier::Tier3 {
                    let mut reason = if source_max_rows > rows {
                        format!(
                            "Blocking materialized view refresh on {} (queries source relation with ~{} rows under AccessExclusiveLock)",
                            refresh.id, source_max_rows
                        )
                    } else {
                        format!("Blocking materialized view refresh on {}", refresh.id)
                    };
                    if is_stale {
                        reason.push_str(" [WARNING: Based on offline/stale statistics]");
                    } else if baseline_missing {
                        reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
                    }

                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::MaterializedView,
                        object_name: refresh.id.to_string(),
                        tier,
                        reason,
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,
                    });
                }
            } else {
                // CONCURRENTLY refresh requires at least one unique index
                let has_unique_index = context.state().has_usable_unique_index(&refresh.id);

                if !has_unique_index {
                    violations.push(Violation { source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::MaterializedView,
                        object_name: refresh.id.to_string(),
                        tier: ViolationTier::Tier1,
                        reason: format!("REFRESH MATERIALIZED VIEW CONCURRENTLY on {} requires a unique index", refresh.id),
                        recipe: "Create a unique index on the materialized view before attempting a concurrent refresh.",
                        dedup_key: None,
                                    sql: None,

                    });
                }
            }
        }
        violations
    }
}
