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
                // CONCURRENTLY refresh requires the materialized view to already be populated
                if context
                    .pre_state()
                    .relations
                    .get(&refresh.id)
                    .is_some_and(|rel| rel.is_populated == Some(false))
                {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::MaterializedView,
                        object_name: refresh.id.to_string(),
                        tier: ViolationTier::Tier1,
                        reason: format!(
                            "REFRESH MATERIALIZED VIEW CONCURRENTLY on {} fails because the view is unpopulated (created WITH NO DATA)",
                            refresh.id
                        ),
                        recipe: "Run an initial non-concurrent REFRESH MATERIALIZED VIEW to populate it before using CONCURRENTLY.",
                        dedup_key: None,
                        sql: None,
                    });
                }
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

pub(crate) struct CreateMaterializedViewWithDataRule;

impl Rule for CreateMaterializedViewWithDataRule {
    fn id(&self) -> &'static str {
        "create-materialized-view-with-data"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Create the materialized view WITH NO DATA, add a unique index, and populate it out-of-band via REFRESH MATERIALIZED VIEW."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_STATS_CAPABILITIES
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::CreateMaterializedView(mv) if !mv.with_no_data)
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::CreateMaterializedView(mv) = context.mutation() else {
            return Vec::new();
        };
        if mv.with_no_data {
            return Vec::new();
        }

        let baseline_available = context.state().baseline_is_available();
        let mut max_rows: u64 = 0;
        let mut any_unknown = false;
        let mut any_baseline_source = false;

        for dep in &mv.depends_on {
            match context.pre_state().relations.get(dep) {
                Some(rel) => {
                    if rel.persistence == Persistence::Temporary {
                        continue;
                    }
                    if rel.generation == 0 {
                        any_baseline_source = true;
                    }
                    let rows = context
                        .state()
                        .effective_estimated_rows(dep, rel)
                        .unwrap_or_else(|| {
                            any_unknown = true;
                            context.config().default_rows
                        });
                    max_rows = max_rows.max(rows);
                }
                None => {
                    any_unknown = true;
                    max_rows = max_rows.max(context.config().default_rows);
                }
            }
        }

        if mv.depends_on.is_empty() {
            return Vec::new();
        }
        if !any_baseline_source && !any_unknown {
            return Vec::new();
        }

        let tier1_threshold = context.config().rule_tier1_threshold(self.id());
        let tier2_threshold = context.config().rule_tier2_threshold(self.id());
        let tier = if max_rows >= tier1_threshold && !any_unknown {
            ViolationTier::Tier1
        } else if max_rows >= tier2_threshold || any_unknown {
            ViolationTier::Tier2
        } else {
            return Vec::new();
        };

        let mut reason = format!(
            "CREATE MATERIALIZED VIEW {} WITH DATA executes the backing query inline during the migration (source relation ~{} rows)",
            mv.id, max_rows
        );
        if any_unknown && !baseline_available {
            reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
        }

        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::MaterializedView,
            object_name: mv.id.to_string(),
            tier,
            reason,
            recipe: self.recipe(),
            dedup_key: None,
            sql: None,
        }]
    }
}

pub(crate) struct AlterViewSecurityInvokerRule;

impl AlterViewSecurityInvokerRule {
    fn has_security_invoker_change(mutation: &Mutation) -> Option<&'static str> {
        match mutation {
            Mutation::SetReloptions {
                kind: crate::_internal::analysis::mutations::ReloptionTarget::View,
                attributes,
                ..
            } if attributes
                .iter()
                .any(|a| a.name.eq_ignore_ascii_case("security_invoker")) =>
            {
                Some("Setting")
            }
            Mutation::ResetReloptions {
                kind: crate::_internal::analysis::mutations::ReloptionTarget::View,
                attributes,
                ..
            } if attributes
                .iter()
                .any(|a| a.name.eq_ignore_ascii_case("security_invoker")) =>
            {
                Some("Resetting")
            }
            _ => None,
        }
    }
}

impl Rule for AlterViewSecurityInvokerRule {
    fn id(&self) -> &'static str {
        "alter-view-security-invoker"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Verify caller role privileges and underlying table RLS policies before toggling security_invoker on an existing view."
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::AlterViewFamily(avf) => avf
                .actions
                .iter()
                .any(|a| Self::has_security_invoker_change(a).is_some()),
            other => Self::has_security_invoker_change(other).is_some(),
        }
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        let (view_id, verb) = match context.mutation() {
            Mutation::AlterViewFamily(avf) => {
                let Some(v) = avf
                    .actions
                    .iter()
                    .find_map(Self::has_security_invoker_change)
                else {
                    return Vec::new();
                };
                (&avf.id, v)
            }
            Mutation::SetReloptions { id, .. } | Mutation::ResetReloptions { id, .. } => {
                let Some(v) = Self::has_security_invoker_change(context.mutation()) else {
                    return Vec::new();
                };
                (id, v)
            }
            _ => return Vec::new(),
        };

        let is_preexisting = match context.pre_state().relations.get(view_id) {
            Some(rel) => rel.persistence != Persistence::Temporary && rel.generation == 0,
            None => !context.state().baseline_is_available(),
        };
        if !is_preexisting {
            return Vec::new();
        }

        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::View,
            object_name: view_id.to_string(),
            tier: self.default_tier(),
            reason: format!(
                "{verb} security_invoker on baseline view {} changes whether queries check privileges and RLS policies as the caller or the view owner",
                view_id
            ),
            recipe: self.recipe(),
            dedup_key: None,
            sql: None,
        }]
    }
}
