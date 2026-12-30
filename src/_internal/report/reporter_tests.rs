#[cfg(test)]
mod tests {
    use crate::_internal::analysis::evidence::{
        EvidenceCode, EvidenceLocation, EvidenceRecord, EvidenceScope,
    };
    use crate::_internal::analysis::outcome::AnalysisOutcome;
    use crate::_internal::analysis::state::Confidence;
    use crate::_internal::report::reporter::{
        Reporter, Verdict, color_enabled, compute_verdict, human_not_evaluated, terminal_block,
        terminal_inline, tier_label_with_color,
    };
    use crate::_internal::report::violations::{
        NotEvaluated, ObjectKind, ReportFinding, SourceLocation, Violation, ViolationTier,
    };
    use crate::api::Certainty;

    fn make_violation(rule_id: &'static str, tier: ViolationTier, reason: &str) -> Violation {
        Violation {
            source_range: None,
            rule_id,

            object_kind: ObjectKind::Unknown,
            object_name: "test.object".to_string(),
            tier,
            reason: reason.to_string(),
            recipe: "test recipe",
            dedup_key: None,
            sql: None,
        }
    }

    #[test]
    fn test_reporter_print_empty() {
        let violations: Vec<Violation> = vec![];
        let confidence = Confidence::Exact;
        let has_failures = Reporter::print_report(&violations, &confidence, &[], false);
        assert!(!has_failures);
    }

    #[test]
    fn test_reporter_print_violations() {
        let violations = vec![
            make_violation(
                "VolatileDefaultRule",
                ViolationTier::Tier1,
                "Tier 1 violation",
            ),
            make_violation("LockScaleRule", ViolationTier::Tier2, "Tier 2 violation"),
            make_violation("SafeRule", ViolationTier::Tier3, "Tier 3 violation"),
        ];

        let confidence = Confidence::Tainted;
        let has_failures = Reporter::print_report(&violations, &confidence, &[], false);
        assert!(has_failures);

        let report = Reporter::json_report(&violations, &confidence, &[]);
        assert_eq!(report["schema_version"], Reporter::JSON_SCHEMA_VERSION);
        assert_eq!(report["confidence"], "Tainted");
        assert_eq!(report["verdict"], "HALT");
        assert_eq!(report["summary"]["total"], 3);
        assert_eq!(report["summary"]["tier1"], 1);
        assert_eq!(report["summary"]["tier2"], 1);
        assert_eq!(report["summary"]["tier3"], 1);
        assert_eq!(report["violations"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn test_markdown_report_includes_the_same_finding_and_location_data() {
        let finding = ReportFinding {
            violation: make_violation("test-rule", ViolationTier::Tier2, "needs review"),
            location: Some(SourceLocation {
                file: "migrations/001.sql".to_string(),
                line: 3,
                column: 5,
            }),
            statement_index: Some(1),
            certainty: Certainty::Exact,
        };

        let markdown =
            Reporter::markdown_report(std::slice::from_ref(&finding), &Confidence::Exact, &[]);
        assert!(markdown.starts_with("# safe-migrate report\n"));
        assert!(markdown.contains("**Verdict:** CAUTIOUS"));
        assert!(markdown.contains("### WARN — test-rule (`test-rule`)"));
        assert!(markdown.contains("`migrations/001.sql:3:5`"));
        assert!(markdown.contains("**Statement:** 1"));
        assert!(markdown.contains("needs review"));
        assert!(
            !markdown.contains("**Certainty:**"),
            "an exact finding needs no certainty line: {markdown}"
        );

        for certainty in [Certainty::Assumed, Certainty::Tainted] {
            let uncertain = ReportFinding {
                certainty,
                ..finding.clone()
            };
            let markdown = Reporter::markdown_report(
                std::slice::from_ref(&uncertain),
                &Confidence::Exact,
                &[],
            );
            assert!(
                markdown.contains(&format!("**Certainty:** {certainty}")),
                "reduced certainty must be visible in the report: {markdown}"
            );
        }
    }

    #[test]
    fn location_aware_json_adds_registry_metadata_without_changing_schema_version() {
        let finding = ReportFinding {
            violation: make_violation(
                "require-concurrent-index",
                ViolationTier::Tier1,
                "index requires a safer strategy",
            ),
            location: None,
            statement_index: Some(1),
            certainty: Certainty::Exact,
        };

        let report = Reporter::json_report_with_locations(&[finding], &Confidence::Exact, &[]);
        assert_eq!(report["schema_version"], Reporter::JSON_SCHEMA_VERSION);
        assert_eq!(report["violations"][0]["statement_index"], 1);
        // The rule title is catalogued once instead of repeated per occurrence.
        assert_eq!(
            report["rules"]["require-concurrent-index"],
            "Require concurrent index"
        );
        assert!(report["violations"][0].get("rule_title").is_none());
        assert!(report["violations"][0].get("impact").is_none());
    }

    #[test]
    fn outcome_reports_include_structured_evidence() {
        let finding = ReportFinding {
            violation: make_violation("test-rule", ViolationTier::Tier2, "needs review"),
            location: None,
            statement_index: Some(1),
            certainty: Certainty::Exact,
        };
        let outcome = AnalysisOutcome::new(
            vec![finding],
            Confidence::Tainted,
            vec![
                EvidenceRecord::new(EvidenceCode::UnsupportedStatement, EvidenceScope::Chain).at(
                    EvidenceLocation {
                        file: "migrations/001.sql".to_string(),
                        statement_index: 1,
                    },
                ),
            ],
        );

        let json = Reporter::json_outcome_with_locations(&outcome, &[]);
        assert_eq!(json["schema_version"], Reporter::JSON_SCHEMA_VERSION);
        assert_eq!(json["evidence"][0]["code"], "unsupported_statement");
        assert_eq!(json["evidence"][0]["location"]["statement_index"], 1);

        let markdown = Reporter::markdown_outcome(&outcome, &[]);
        assert!(markdown.contains("## Analysis evidence"));
        assert!(markdown.contains("`unsupported_statement`"));
        assert!(markdown.contains("migrations/001.sql"));
    }

    #[test]
    fn representative_reports_match_complete_goldens() {
        let finding = ReportFinding {
            violation: make_violation("test-rule", ViolationTier::Tier2, "needs review"),
            location: Some(SourceLocation {
                file: "migrations/001.sql".to_string(),
                line: 3,
                column: 5,
            }),
            statement_index: Some(1),
            certainty: Certainty::Exact,
        };

        let json = Reporter::json_report_with_locations(
            std::slice::from_ref(&finding),
            &Confidence::Exact,
            &[],
        );
        let expected_json: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/golden/representative-report.json"
        ))
        .expect("JSON golden must be valid");
        assert_eq!(json, expected_json);

        let markdown =
            Reporter::markdown_report(std::slice::from_ref(&finding), &Confidence::Exact, &[]);
        assert_eq!(
            markdown,
            include_str!("../../../tests/golden/representative-report.md")
        );

        let canonical_json = serde_json::to_string_pretty(&json).expect("serialize report");
        for _ in 0..32 {
            assert_eq!(
                serde_json::to_string_pretty(&Reporter::json_report_with_locations(
                    std::slice::from_ref(&finding),
                    &Confidence::Exact,
                    &[],
                ))
                .expect("serialize repeated report"),
                canonical_json,
                "JSON output must be byte-stable across repeated runs"
            );
            assert_eq!(
                Reporter::markdown_report(std::slice::from_ref(&finding), &Confidence::Exact, &[]),
                markdown,
                "Markdown output must be byte-stable across repeated runs"
            );
        }
    }

    #[test]
    fn markdown_report_uses_a_safe_fence_for_sql_containing_backticks() {
        let finding = ReportFinding {
            location: None,
            statement_index: None,
            certainty: Certainty::Exact,
            violation: Violation {
                source_range: None,
                rule_id: "test-rule",

                object_kind: ObjectKind::Table,
                object_name: "example".to_string(),
                tier: ViolationTier::Tier2,
                reason: "needs review".to_string(),
                recipe: "review it",
                dedup_key: None,
                sql: Some("SELECT '```';".to_string()),
            },
        };

        let markdown = Reporter::markdown_report(&[finding], &Confidence::Exact, &[]);
        assert!(markdown.contains("\n````sql\nSELECT '```';\n````\n"));
    }

    #[test]
    fn markdown_sql_blocks_render_controls_inertly() {
        let mut violation = make_violation("test-rule", ViolationTier::Tier2, "review");
        violation.sql = Some("SELECT '\x1b[2J';\n\tSELECT 1;".to_string());
        let finding = ReportFinding {
            violation,
            location: None,
            statement_index: None,
            certainty: Certainty::Exact,
        };

        let markdown = Reporter::markdown_report(&[finding], &Confidence::Exact, &[]);
        assert!(!markdown.contains('\x1b'));
        assert!(markdown.contains("SELECT '\\u{1b}[2J';\n\tSELECT 1;"));
    }

    #[test]
    fn markdown_inline_values_cannot_create_report_structure() {
        let finding = ReportFinding {
            location: Some(SourceLocation {
                file: "migrations/001.sql\n## forged".to_string(),
                line: 1,
                column: 1,
            }),
            statement_index: Some(1),
            certainty: Certainty::Exact,
            violation: Violation {
                source_range: None,
                rule_id: "test-rule",

                object_kind: ObjectKind::Table,
                object_name: "entry\n## forged <details>".to_string(),
                tier: ViolationTier::Tier2,
                reason: "review\r\n## forged".to_string(),
                recipe: "escape | inline <markup>",
                dedup_key: None,
                sql: None,
            },
        };

        let markdown = Reporter::markdown_report(&[finding], &Confidence::Exact, &[]);
        assert!(!markdown.contains("\n## forged"));
        assert!(markdown.contains("entry ## forged \\<details\\>"));
        assert!(markdown.contains("escape \\| inline \\<markup\\>"));
    }

    #[test]
    fn markdown_inline_values_render_controls_inertly() {
        let finding = ReportFinding {
            location: Some(SourceLocation {
                file: "migrations/\x1b[2J.sql".to_string(),
                line: 1,
                column: 1,
            }),
            statement_index: None,
            certainty: Certainty::Exact,
            violation: Violation {
                source_range: None,
                rule_id: "test-rule",

                object_kind: ObjectKind::Table,
                object_name: "entry\x1b[2J".to_string(),
                tier: ViolationTier::Tier2,
                reason: "review\x1b[2J".to_string(),
                recipe: "review",
                dedup_key: None,
                sql: None,
            },
        };

        let markdown = Reporter::markdown_report(&[finding], &Confidence::Exact, &[]);
        assert!(!markdown.contains('\x1b'));
        assert!(markdown.contains("entry\\\\u{1b}[2J"));
        assert!(markdown.contains("migrations/\\u{1b}[2J.sql"));
    }

    #[test]
    fn terminal_values_render_control_characters_inertly() {
        assert_eq!(terminal_inline("name\n\u{1b}[31m"), "name\\n\\u{1b}[31m");
        assert_eq!(terminal_inline("café_日本"), "café_日本");
        assert_eq!(
            terminal_block("SELECT\n'\u{1b}[31m';"),
            "SELECT\n'\\u{1b}[31m';"
        );
    }

    #[test]
    fn verdict_may_not_read_safer_than_cautious_while_a_blocking_rule_was_not_evaluated() {
        let violations = vec![make_violation("test-rule", ViolationTier::Tier3, "safe")];
        assert_eq!(compute_verdict(&violations), Verdict::Safe);

        let blocked = vec![crate::_internal::report::violations::NotEvaluated {
            rule_id: "destructive-cascade",
            tier: ViolationTier::Tier1,
            cause: crate::_internal::analysis::evidence::EvidenceCode::CatalogCoverageIncomplete,
            sql: None,
            recipe: "Re-sync without `--schemas`.".to_string(),
            missing_schemas: Vec::new(),
        }];
        assert_eq!(
            crate::_internal::report::reporter::compute_verdict_with(&violations, &blocked),
            Verdict::Cautious,
            "SAFE must mean every blocking check actually ran"
        );

        let irreversible = vec![Violation {
            source_range: None,
            rule_id: "irreversible-migration",
            object_kind: ObjectKind::Table,
            object_name: "public.test".to_string(),
            tier: ViolationTier::Tier3,
            reason: "irreversible operation on empty table".to_string(),
            recipe: "ensure backups exist before deploying",
            dedup_key: None,
            sql: None,
        }];
        assert_eq!(compute_verdict(&irreversible), Verdict::SafeWithRisk);
        assert_eq!(
            crate::_internal::report::reporter::compute_verdict_with(&irreversible, &blocked),
            Verdict::Cautious,
            "an uncheckable blocking rule must cap SAFE WITH RISK as well"
        );

        let low_tier = vec![crate::_internal::report::violations::NotEvaluated {
            rule_id: "prefer-timestamptz",
            tier: ViolationTier::Tier2,
            cause: crate::_internal::analysis::evidence::EvidenceCode::UnmodeledState,
            sql: None,
            recipe: "Outside the model.".to_string(),
            missing_schemas: Vec::new(),
        }];
        assert_eq!(
            crate::_internal::report::reporter::compute_verdict_with(&violations, &low_tier),
            Verdict::Safe,
            "a skipped non-blocking rule does not block a SAFE verdict"
        );
    }

    fn make_skipped(
        rule_id: &'static str,
        tier: ViolationTier,
        cause: EvidenceCode,
        recipe: &str,
    ) -> NotEvaluated {
        NotEvaluated {
            rule_id,
            tier,
            cause,
            sql: None,
            recipe: recipe.to_string(),
            missing_schemas: Vec::new(),
        }
    }

    #[test]
    fn human_report_renders_skipped_checks_with_their_remedy() {
        let skipped = vec![make_skipped(
            "destructive-cascade",
            ViolationTier::Tier1,
            EvidenceCode::CatalogCoverageIncomplete,
            "Re-sync without `--schemas`.",
        )];

        let rendered = human_not_evaluated(&skipped);
        assert!(rendered.contains("Checks not evaluated (1):"));
        assert!(rendered.contains("catalog_coverage_incomplete"));
        assert!(rendered.contains("rules  : destructive-cascade [Tier1]"));
        assert!(rendered.contains("remedy : Re-sync without `--schemas`."));
        assert_eq!(human_not_evaluated(&[]), "");
    }

    #[test]
    fn human_skipped_checks_group_by_cause_and_remedy() {
        let skipped = vec![
            make_skipped(
                "rule-a",
                ViolationTier::Tier1,
                EvidenceCode::UnmodeledState,
                "Outside the model.",
            ),
            make_skipped(
                "rule-b",
                ViolationTier::Tier2,
                EvidenceCode::UnmodeledState,
                "Outside the model.",
            ),
            make_skipped(
                "rule-c",
                ViolationTier::Tier1,
                EvidenceCode::BaselineUnavailable,
                "Run `safe-migrate sync` to build a baseline.",
            ),
        ];

        let rendered = human_not_evaluated(&skipped);
        assert!(rendered.contains("Checks not evaluated (3):"));
        // Two rules sharing a cause and remedy collapse into one group.
        assert_eq!(rendered.matches("unmodeled_state").count(), 1);
        assert!(rendered.contains("rules  : rule-a [Tier1], rule-b [Tier2]"));
        assert_eq!(rendered.matches("Outside the model.").count(), 1);
        // A distinct remedy gets its own group.
        assert!(rendered.contains("baseline_unavailable"));
        assert!(rendered.contains("rules  : rule-c [Tier1]"));
    }

    #[test]
    fn human_skipped_checks_render_controls_inertly() {
        let skipped = vec![make_skipped(
            "destructive-cascade",
            ViolationTier::Tier1,
            EvidenceCode::UnmodeledState,
            "run \u{1b}[2J sync",
        )];

        let rendered = human_not_evaluated(&skipped);
        assert!(!rendered.contains('\x1b'));
        assert!(rendered.contains("run \\u{1b}[2J sync"));
    }

    #[test]
    fn markdown_report_folds_grouped_not_evaluated_checks_under_a_count() {
        let outcome = AnalysisOutcome::new(Vec::new(), Confidence::Exact, Vec::new());
        let skipped = vec![
            make_skipped(
                "rule-a",
                ViolationTier::Tier1,
                EvidenceCode::UnmodeledState,
                "Outside the model.",
            ),
            make_skipped(
                "rule-b",
                ViolationTier::Tier2,
                EvidenceCode::UnmodeledState,
                "Outside the model.",
            ),
            make_skipped(
                "rule-c",
                ViolationTier::Tier1,
                EvidenceCode::BaselineUnavailable,
                "Run `safe-migrate sync` to build a baseline.",
            ),
        ];

        let markdown = Reporter::markdown_outcome(&outcome, &skipped);
        assert!(markdown.contains("## Not evaluated"));
        assert!(markdown.contains("3 checks were not evaluated"));
        assert!(markdown.contains("expand for the causes, rules, and remedies"));
        assert!(!markdown.contains("required evidence was unavailable"));
        assert!(markdown.contains("<details>"));
        assert!(markdown.contains("</details>"));
        assert!(markdown.contains("| Cause | Rules | Remedy |"));
        // Same cause and remedy collapse into one row; the remedy appears once.
        assert_eq!(markdown.matches("| `unmodeled_state` |").count(), 1);
        assert!(markdown.contains("`rule-a` (Tier1)<br>`rule-b` (Tier2)"));
        assert_eq!(markdown.matches("Outside the model.").count(), 1);
        assert!(markdown.contains("| `baseline_unavailable` |"));
        assert!(markdown.contains("`rule-c` (Tier1)"));
    }

    #[test]
    fn markdown_single_not_evaluated_check_is_singular() {
        let outcome = AnalysisOutcome::new(Vec::new(), Confidence::Exact, Vec::new());
        let skipped = vec![make_skipped(
            "rule-a",
            ViolationTier::Tier1,
            EvidenceCode::UnmodeledState,
            "Outside the model.",
        )];

        let markdown = Reporter::markdown_outcome(&outcome, &skipped);
        assert!(markdown.contains("1 check was not evaluated"));
    }

    #[test]
    fn markdown_not_evaluated_cannot_forge_a_details_block() {
        let outcome = AnalysisOutcome::new(Vec::new(), Confidence::Exact, Vec::new());
        let skipped = vec![make_skipped(
            "rule-a",
            ViolationTier::Tier1,
            EvidenceCode::UnmodeledState,
            "close </details> | forged <details>",
        )];

        let markdown = Reporter::markdown_outcome(&outcome, &skipped);
        assert!(markdown.contains("close \\</details\\> \\| forged \\<details\\>"));
        assert_eq!(markdown.matches("<details>").count(), 1);
        assert_eq!(markdown.matches("</details>").count(), 1);
    }

    #[test]
    fn human_and_markdown_not_evaluated_compacts_large_rule_lists() {
        let outcome = AnalysisOutcome::new(Vec::new(), Confidence::Exact, Vec::new());
        let skipped = vec![
            make_skipped(
                "rule-1",
                ViolationTier::Tier1,
                EvidenceCode::UnknownObjectState,
                "Sync schema.",
            ),
            make_skipped(
                "rule-2",
                ViolationTier::Tier1,
                EvidenceCode::UnknownObjectState,
                "Sync schema.",
            ),
            make_skipped(
                "rule-3",
                ViolationTier::Tier2,
                EvidenceCode::UnknownObjectState,
                "Sync schema.",
            ),
            make_skipped(
                "rule-4",
                ViolationTier::Tier3,
                EvidenceCode::UnknownObjectState,
                "Sync schema.",
            ),
        ];

        let human = human_not_evaluated(&skipped);
        assert!(human.contains("rules  : 4 rules skipped (2 Tier 1, 1 Tier 2, 1 Tier 3)"));

        let markdown = Reporter::markdown_outcome(&outcome, &skipped);
        assert!(markdown.contains("4 rules (2 Tier 1, 1 Tier 2, 1 Tier 3)"));
    }

    #[test]
    fn test_verdict_halt_tier1() {
        let violations = vec![make_violation("test-rule", ViolationTier::Tier1, "halt")];
        assert_eq!(compute_verdict(&violations), Verdict::Halt);
    }

    #[test]
    fn test_verdict_cautious_tier2() {
        let violations = vec![
            make_violation("test-rule", ViolationTier::Tier2, "warn"),
            make_violation("test-rule", ViolationTier::Tier3, "safe"),
        ];
        assert_eq!(compute_verdict(&violations), Verdict::Cautious);
    }

    #[test]
    fn test_verdict_safe_with_risk() {
        let violations = vec![Violation {
            source_range: None,
            rule_id: "irreversible-migration",
            object_kind: ObjectKind::Table,
            object_name: "public.test".to_string(),
            tier: ViolationTier::Tier3,
            reason: "irreversible operation on empty table".to_string(),
            recipe: "ensure backups exist before deploying",
            dedup_key: None,
            sql: None,
        }];
        assert_eq!(compute_verdict(&violations), Verdict::SafeWithRisk);
    }

    #[test]
    fn test_verdict_safe() {
        let violations = vec![make_violation(
            "test-rule",
            ViolationTier::Tier3,
            "safe info",
        )];
        assert_eq!(compute_verdict(&violations), Verdict::Safe);
    }

    #[test]
    fn test_verdict_empty() {
        let violations: Vec<Violation> = vec![];
        assert_eq!(compute_verdict(&violations), Verdict::Safe);
    }

    #[test]
    fn test_tainted_safe_verdict_requires_review() {
        assert_eq!(
            Verdict::Safe.recommendation(&Confidence::Tainted),
            "no blocking finding, but baseline evidence is uncertain — review before deploying"
        );
    }

    #[test]
    fn test_tainted_safe_with_risk_keeps_backup_guidance() {
        assert_eq!(
            Verdict::SafeWithRisk.recommendation(&Confidence::Tainted),
            "irreversible operations present and baseline evidence is uncertain — ensure backups exist and review before deploying"
        );
    }

    #[test]
    fn test_exact_safe_verdict_does_not_guarantee_deployment() {
        let recommendation = Verdict::Safe.recommendation(&Confidence::Exact);
        assert_eq!(recommendation, "no modeled blocking findings");
        assert!(!recommendation.contains("safe to deploy"));
    }

    #[test]
    fn test_no_color_toggling() {
        let tier1_plain = tier_label_with_color(&ViolationTier::Tier1, false);
        assert_eq!(tier1_plain, "HALT");

        let tier1_colored_style = tier_label_with_color(&ViolationTier::Tier1, true);
        assert!(tier1_colored_style.contains("HALT"));
        assert!(tier1_colored_style.contains("\x1b["));
    }

    #[test]
    fn color_requires_a_terminal_and_the_absence_of_no_color() {
        // Piped or redirected output must never carry escape codes.
        assert!(!color_enabled(false, false));
        assert!(!color_enabled(true, true));
        assert!(!color_enabled(true, false));
        assert!(color_enabled(false, true));
    }

    #[test]
    fn test_inferred_schema_label() {
        use crate::_internal::analysis::state::AnalysisState;
        use crate::_internal::ast::identifiers::{Ident, QualifiedName};
        use crate::_internal::db::cache::DbCache;

        let state = AnalysisState::new(DbCache::new());
        // Resolve relation ID without schema
        let name = QualifiedName::new(None, Ident::new("accounts", false));
        let resolved = state.resolve_relation_id(&name);
        assert!(resolved.inferred_schema);
        assert_eq!(resolved.to_string(), "public.accounts (inferred)");

        // Resolve relation ID with schema
        let name_with_schema = QualifiedName::new(
            Some(Ident::new("public", false)),
            Ident::new("accounts", false),
        );
        let resolved_with_schema = state.resolve_relation_id(&name_with_schema);
        assert!(!resolved_with_schema.inferred_schema);
        assert_eq!(resolved_with_schema.to_string(), "public.accounts");
    }

    #[test]
    fn test_reporter_clean_names() {
        let violations = vec![
            Violation {
                source_range: None,
                rule_id: "test-rule",

                object_kind: ObjectKind::Database,
                object_name: "public.production_db (inferred)".to_string(),
                tier: ViolationTier::Tier3,
                reason: "testing".to_string(),
                recipe: "recipe",
                dedup_key: None,
                sql: None,
            },
            Violation {
                source_range: None,
                rule_id: "test-rule-unknown",

                object_kind: ObjectKind::Unknown,
                object_name: "<dynamic>".to_string(),
                tier: ViolationTier::Tier3,
                reason: "testing".to_string(),
                recipe: "recipe",
                dedup_key: None,
                sql: None,
            },
        ];
        let confidence = Confidence::Exact;
        let has_failures = Reporter::print_report(&violations, &confidence, &[], false);
        assert!(!has_failures);
    }

    #[test]
    fn every_reported_rule_id_carries_a_title() {
        // A finding whose id has no descriptor reaches a consumer as a bare
        // slug, because `rules` is where titles are cited once.
        for rule in crate::_internal::rules::registry::ALL_SECONDARY_RULES {
            assert!(
                crate::_internal::rules::registry::rule_title(rule.id).is_some(),
                "secondary rule '{}' has no title",
                rule.id
            );
            assert_ne!(rule.title, rule.id, "a title must not be the id");
        }

        let findings = vec![
            ReportFinding {
                violation: make_violation(
                    "require-concurrent-drop-index",
                    ViolationTier::Tier2,
                    "x",
                ),
                location: None,
                certainty: Certainty::Exact,
                statement_index: None,
            },
            ReportFinding {
                violation: make_violation("inline-suppression-disabled", ViolationTier::Tier1, "x"),
                location: None,
                certainty: Certainty::Exact,
                statement_index: None,
            },
        ];
        let report = Reporter::json_report_with_locations(&findings, &Confidence::Exact, &[]);
        assert_eq!(
            report["rules"]["require-concurrent-drop-index"],
            "Require concurrent drop index"
        );
        assert_eq!(
            report["rules"]["inline-suppression-disabled"],
            "Inline suppression disabled"
        );
    }

    #[test]
    fn human_grouping_promotes_highest_severity_and_orders_groups_by_severity() {
        use crate::_internal::report::reporter::group_violations_by_severity;

        let mut safe_first = make_violation("safe-rule", ViolationTier::Tier3, "safe");
        safe_first.sql = Some("ALTER TABLE users ADD COLUMN a INT;".to_string());
        safe_first.object_name = "public.users".to_string();

        let mut halt_second = make_violation("halt-rule", ViolationTier::Tier1, "halt");
        halt_second.sql = Some("ALTER TABLE users ADD COLUMN a INT;".to_string());
        halt_second.object_name = "public.users".to_string();

        let mut warn_other = make_violation("warn-rule", ViolationTier::Tier2, "warn");
        warn_other.sql = Some("ALTER TABLE orders ADD COLUMN b INT;".to_string());
        warn_other.object_name = "public.orders".to_string();

        let violations = vec![warn_other, safe_first, halt_second];
        let groups = group_violations_by_severity(&violations);
        assert_eq!(groups.len(), 2);
        // Group with Tier1 violation is promoted to first group with Tier1 as primary.
        assert_eq!(groups[0].0, 2);
        assert_eq!(groups[0].1, vec![1]);
        // Tier2 group follows.
        assert_eq!(groups[1].0, 0);
        assert!(groups[1].1.is_empty());
    }

    #[test]
    fn json_and_markdown_reports_populate_not_evaluated_and_rules_catalogue() {
        let skipped = vec![NotEvaluated {
            rule_id: "require-concurrent-index",
            tier: ViolationTier::Tier1,
            cause: EvidenceCode::BaselineUnavailable,
            sql: Some("CREATE INDEX idx ON users (id);".to_string()),
            recipe: NotEvaluated::recipe_for(EvidenceCode::BaselineUnavailable, &[]),
            missing_schemas: Vec::new(),
        }];

        let json = Reporter::json_report(&[], &Confidence::Tainted, &skipped);
        assert_eq!(json["not_evaluated"].as_array().unwrap().len(), 1);
        assert_eq!(
            json["rules"]["require-concurrent-index"],
            "Require concurrent index"
        );

        let markdown = Reporter::markdown_report(&[], &Confidence::Tainted, &skipped);
        assert!(markdown.contains("## Rules"));
        assert!(markdown.contains("`require-concurrent-index`"));
        assert!(markdown.contains("## Not evaluated"));
    }
}
