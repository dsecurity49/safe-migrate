//! Output formatters (`Human`, `Json`, `Markdown`) for migration analysis findings and `NotEvaluated` notices.

use crate::_internal::analysis::evidence::EvidenceRecord;
use crate::_internal::analysis::outcome::AnalysisOutcome;
use crate::_internal::analysis::state::Confidence;
use crate::_internal::report::violations::{NotEvaluated, ReportFinding, Violation, ViolationTier};
use crate::_internal::rules::destructive::IRREVERSIBLE_MIGRATION_RULE_ID;
use crate::_internal::rules::registry;
use crate::api::Certainty;
use comfy_table::Table;
use owo_colors::{OwoColorize, Style};
use std::io::IsTerminal;

/// Four-way verdict classification based on violation tiers.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Halt,         // any Tier 1
    Cautious,     // Tier 2 present, no Tier 1
    SafeWithRisk, // Tier 3 irreversible present, no Tier 1 or 2
    Safe,         // all Tier 3 non-irreversible or no findings
}

impl Verdict {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Verdict::Halt => "HALT",
            Verdict::Cautious => "CAUTIOUS",
            Verdict::SafeWithRisk => "SAFE WITH RISK",
            Verdict::Safe => "SAFE",
        }
    }

    pub(crate) fn recommendation(&self, confidence: &Confidence) -> &'static str {
        if confidence == &Confidence::Tainted {
            return match self {
                Verdict::Halt => "do not deploy",
                Verdict::SafeWithRisk => {
                    "irreversible operations present and baseline evidence is uncertain — ensure backups exist and review before deploying"
                }
                _ => {
                    "no blocking finding, but baseline evidence is uncertain — review before deploying"
                }
            };
        }
        match self {
            Verdict::Halt => "do not deploy",
            Verdict::Cautious => "review warnings before deploy",
            Verdict::SafeWithRisk => "irreversible operations present — ensure backups exist",
            Verdict::Safe => "no modeled blocking findings",
        }
    }
}

/// Compute the overall verdict from a set of violations.
pub(crate) fn compute_verdict(violations: &[Violation]) -> Verdict {
    compute_verdict_with(violations, &[])
}

/// As [`compute_verdict`], but a verdict may not read safer than `CAUTIOUS`
/// while a blocking-capable rule did not run: SAFE must mean every check ran.
pub(crate) fn compute_verdict_with(
    violations: &[Violation],
    not_evaluated: &[crate::_internal::report::violations::NotEvaluated],
) -> Verdict {
    compute_verdict_with_iter(violations.iter(), not_evaluated)
}

/// As [`compute_verdict_with`], borrowing violations from any source.
pub(crate) fn compute_verdict_with_iter<'a>(
    violations: impl Iterator<Item = &'a Violation>,
    not_evaluated: &[crate::_internal::report::violations::NotEvaluated],
) -> Verdict {
    let verdict = verdict_from_violations(violations);
    let blocked_by_gap = matches!(verdict, Verdict::Safe | Verdict::SafeWithRisk)
        && not_evaluated
            .iter()
            .any(|entry| entry.tier == ViolationTier::Tier1);
    if blocked_by_gap {
        Verdict::Cautious
    } else {
        verdict
    }
}

fn verdict_from_violations<'a>(violations: impl Iterator<Item = &'a Violation>) -> Verdict {
    let mut has_tier1 = false;
    let mut has_tier2 = false;
    let mut has_irreversible_tier3 = false;
    for violation in violations {
        has_tier1 |= violation.tier == ViolationTier::Tier1;
        has_tier2 |= violation.tier == ViolationTier::Tier2;
        has_irreversible_tier3 |= violation.tier == ViolationTier::Tier3
            && violation.rule_id == IRREVERSIBLE_MIGRATION_RULE_ID;
    }

    match (has_tier1, has_tier2, has_irreversible_tier3) {
        (true, _, _) => Verdict::Halt,
        (false, true, _) => Verdict::Cautious,
        (false, false, true) => Verdict::SafeWithRisk,
        (false, false, false) => Verdict::Safe,
    }
}

/// Whether the human report may emit ANSI styling.
///
/// Honours the `NO_COLOR` convention and never styles output that is not going
/// to a terminal, so redirected or piped reports stay free of escape codes.
pub(crate) fn color_enabled(no_color_env: bool, stdout_is_terminal: bool) -> bool {
    !no_color_env && stdout_is_terminal
}

fn no_color(no_color_flag: bool) -> bool {
    !color_enabled(
        no_color_flag || std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty()),
        std::io::stdout().is_terminal(),
    )
}

fn violation_tier_rank(tier: &ViolationTier) -> u8 {
    match tier {
        ViolationTier::Tier1 => 0,
        ViolationTier::Tier2 => 1,
        ViolationTier::Tier3 => 2,
    }
}

/// Groups violations sharing `(sql, object_name)` with the highest-severity
/// finding (`Tier1` > `Tier2` > `Tier3`) promoted to primary, then orders
/// groups stably by primary severity.
pub(super) fn group_violations_by_severity(violations: &[Violation]) -> Vec<(usize, Vec<usize>)> {
    let mut raw_groups: Vec<Vec<usize>> = Vec::new();
    let mut sql_to_group_idx: std::collections::HashMap<(&str, &str), usize> =
        std::collections::HashMap::new();

    for (i, v) in violations.iter().enumerate() {
        if let Some(sql) = &v.sql {
            let key = (sql.as_str(), v.object_name.as_str());
            if let Some(&gi) = sql_to_group_idx.get(&key) {
                raw_groups[gi].push(i);
                continue;
            }
            let new_gi = raw_groups.len();
            raw_groups.push(vec![i]);
            sql_to_group_idx.insert(key, new_gi);
        } else {
            raw_groups.push(vec![i]);
        }
    }

    let mut groups: Vec<(usize, Vec<usize>)> = raw_groups
        .into_iter()
        .map(|mut members| {
            members.sort_by_key(|&idx| (violation_tier_rank(&violations[idx].tier), idx));
            let primary = members.remove(0);
            (primary, members)
        })
        .collect();
    groups.sort_by_key(|(primary, _)| violation_tier_rank(&violations[*primary].tier));
    groups
}

pub(super) fn tier_label_with_color(tier: &ViolationTier, color: bool) -> String {
    let label = match tier {
        ViolationTier::Tier1 => "HALT",
        ViolationTier::Tier2 => "WARN",
        ViolationTier::Tier3 => "SAFE",
    };
    if color {
        match tier {
            ViolationTier::Tier1 => label.style(Style::new().red().bold()).to_string(),
            ViolationTier::Tier2 => label.style(Style::new().yellow().bold()).to_string(),
            ViolationTier::Tier3 => label.style(Style::new().green().bold()).to_string(),
        }
    } else {
        label.to_string()
    }
}

fn terminal_width() -> usize {
    #[cfg(feature = "cli")]
    {
        terminal_size::terminal_size()
            .map(|(w, _)| w.0 as usize)
            .unwrap_or(80)
            .max(60)
    }
    #[cfg(not(feature = "cli"))]
    {
        80
    }
}

/// Rule titles for exactly the rules a report cites. Kept out of each finding
/// because it is identical for every occurrence of a rule.
fn rules_catalogue<'a>(rule_ids: impl Iterator<Item = &'a str>) -> serde_json::Value {
    let mut catalogue = serde_json::Map::new();
    for rule_id in rule_ids {
        if catalogue.contains_key(rule_id) {
            continue;
        }
        if let Some(title) = registry::rule_title(rule_id) {
            catalogue.insert(rule_id.to_string(), serde_json::json!(title));
        }
    }
    serde_json::Value::Object(catalogue)
}

pub(crate) struct Reporter;

impl Reporter {
    // v3 adds the top-level `not_evaluated` object, whose entries carry an
    // optional `missing_schemas` list.
    pub(crate) const JSON_SCHEMA_VERSION: u32 = 3;

    fn build_json_report<'a, I, E, N>(
        violations: I,
        violations_value: serde_json::Value,
        confidence: &Confidence,
        evidence: &E,
        not_evaluated: &[crate::_internal::report::violations::NotEvaluated],
        not_evaluated_value: &N,
    ) -> serde_json::Value
    where
        I: Iterator<Item = &'a Violation> + Clone,
        E: serde::Serialize + ?Sized,
        N: serde::Serialize + ?Sized,
    {
        let verdict = compute_verdict_with_iter(violations.clone(), not_evaluated);
        let (mut total, mut tier1, mut tier2, mut tier3) = (0usize, 0usize, 0usize, 0usize);
        for violation in violations.clone() {
            total += 1;
            match violation.tier {
                ViolationTier::Tier1 => tier1 += 1,
                ViolationTier::Tier2 => tier2 += 1,
                ViolationTier::Tier3 => tier3 += 1,
            }
        }
        // A check that did not run still needs its title, or a consumer cannot
        // label the entry it is told about.
        let rules = rules_catalogue(
            violations
                .map(|violation| violation.rule_id)
                .chain(not_evaluated.iter().map(|entry| entry.rule_id)),
        );
        serde_json::json!({
            "schema_version": Self::JSON_SCHEMA_VERSION,
            "confidence": match confidence {
                Confidence::Exact => "Exact",
                Confidence::Tainted => "Tainted",
            },
            "verdict": verdict.label(),
            "summary": {
                "total": total,
                "tier1": tier1,
                "tier2": tier2,
                "tier3": tier3,
            },
            "evidence": evidence,
            "rules": rules,
            "violations": violations_value,
            "not_evaluated": not_evaluated_value,
        })
    }

    fn serialize_report_findings(findings: &[ReportFinding]) -> serde_json::Value {
        serde_json::Value::Array(
            findings
                .iter()
                .map(|finding| {
                    serde_json::to_value(finding).unwrap_or_else(|error| {
                        serde_json::json!({
                            "rule_id": finding.violation.rule_id,
                            "message": "Failed to serialize report finding",
                            "serialization_error": error.to_string(),
                        })
                    })
                })
                .collect(),
        )
    }

    #[cfg(test)]
    pub(crate) fn json_report(
        violations: &[Violation],
        confidence: &Confidence,
        not_evaluated: &[crate::_internal::report::violations::NotEvaluated],
    ) -> serde_json::Value {
        let violations_value =
            serde_json::to_value(violations).expect("violations are always serializable");
        Self::build_json_report(
            violations.iter(),
            violations_value,
            confidence,
            &[] as &[()],
            not_evaluated,
            not_evaluated,
        )
    }

    /// Serialize a complete immutable analysis outcome with a caller-supplied
    /// `not_evaluated` wire payload, building the JSON object in a single pass.
    pub(crate) fn json_outcome_with_locations_and_not_evaluated<N: serde::Serialize + ?Sized>(
        outcome: &AnalysisOutcome<ReportFinding>,
        not_evaluated: &[crate::_internal::report::violations::NotEvaluated],
        not_evaluated_value: &N,
    ) -> serde_json::Value {
        Self::build_json_report(
            outcome.findings.iter().map(|finding| &finding.violation),
            Self::serialize_report_findings(&outcome.findings),
            &outcome.confidence,
            &outcome.evidence,
            not_evaluated,
            not_evaluated_value,
        )
    }

    /// Serialize a complete immutable analysis outcome. Schema v2 adds stable
    /// evidence alongside the existing finding contract.
    #[cfg(test)]
    pub(crate) fn json_outcome_with_locations(
        outcome: &AnalysisOutcome<ReportFinding>,
        not_evaluated: &[crate::_internal::report::violations::NotEvaluated],
    ) -> serde_json::Value {
        Self::json_outcome_with_locations_and_not_evaluated(outcome, not_evaluated, not_evaluated)
    }

    /// Additive JSON rendering that includes file/line locations when analysis
    /// was invoked with source-aware reporting.
    #[cfg(test)]
    pub(crate) fn json_report_with_locations(
        findings: &[ReportFinding],
        confidence: &Confidence,
        not_evaluated: &[crate::_internal::report::violations::NotEvaluated],
    ) -> serde_json::Value {
        Self::build_json_report(
            findings.iter().map(|finding| &finding.violation),
            Self::serialize_report_findings(findings),
            confidence,
            &[] as &[()],
            not_evaluated,
            not_evaluated,
        )
    }

    /// Deterministic Markdown rendering for pull-request artifacts. It uses
    /// the same verdict, confidence, tier, and finding data as JSON output.
    pub(crate) fn markdown_report(
        findings: &[ReportFinding],
        confidence: &Confidence,
        not_evaluated: &[crate::_internal::report::violations::NotEvaluated],
    ) -> String {
        let violations: Vec<_> = findings
            .iter()
            .map(|finding| finding.violation.clone())
            .collect();
        let verdict = compute_verdict_with(&violations, not_evaluated);
        let confidence = match confidence {
            Confidence::Exact => "Exact",
            Confidence::Tainted => "Tainted",
        };
        let tier1 = violations
            .iter()
            .filter(|violation| violation.tier == ViolationTier::Tier1)
            .count();
        let tier2 = violations
            .iter()
            .filter(|violation| violation.tier == ViolationTier::Tier2)
            .count();
        let tier3 = violations
            .iter()
            .filter(|violation| violation.tier == ViolationTier::Tier3)
            .count();

        let mut output = format!(
            "# safe-migrate report\n\n**Verdict:** {}  \n**Confidence:** {}\n\n| Severity | Findings |\n| --- | ---: |\n| HALT (Tier 1) | {} |\n| WARN (Tier 2) | {} |\n| SAFE (Tier 3) | {} |\n",
            verdict.label(),
            confidence,
            tier1,
            tier2,
            tier3
        );

        if findings.is_empty() {
            output.push_str("\nNo findings detected.\n");
            output.push_str(&Self::markdown_rules_catalogue(
                not_evaluated.iter().map(|entry| entry.rule_id),
            ));
            append_markdown_not_evaluated(&mut output, not_evaluated);
            return output;
        }

        output.push_str("\n## Findings\n");
        for finding in findings {
            let violation = &finding.violation;
            output.push_str(&format!(
                "\n### {} — {} (`{}`)\n\n",
                markdown_tier_label(&violation.tier),
                registry::rule_title(violation.rule_id).unwrap_or(violation.rule_id),
                markdown_code(violation.rule_id)
            ));
            if let Some(location) = &finding.location {
                output.push_str(&format!(
                    "**Location:** `{}:{}:{}`  \n",
                    markdown_code(&location.file),
                    location.line,
                    location.column
                ));
            }
            if let Some(statement_index) = finding.statement_index {
                output.push_str(&format!("**Statement:** {}  \n", statement_index));
            }
            if finding.certainty != Certainty::Exact {
                output.push_str(&format!(
                    "**Certainty:** {}  \n",
                    markdown_escape(&finding.certainty.to_string())
                ));
            }
            output.push_str(&format!(
                "**Object:** {} {}  \n**Reason:** {}  \n**Recommendation:** {}\n",
                violation.object_kind,
                markdown_escape(&violation.object_name),
                markdown_escape(&violation.reason),
                markdown_escape(
                    &violation
                        .recipe
                        .lines()
                        .map(str::trim)
                        .filter(|line| !line.is_empty())
                        .collect::<Vec<_>>()
                        .join(" ")
                )
            ));
            if let Some(sql) = &violation.sql
                && !sql.trim().is_empty()
            {
                output.push_str(&markdown_sql_block(sql.trim()));
            }
        }
        output.push_str(&Self::markdown_rules_catalogue(
            findings
                .iter()
                .map(|finding| finding.violation.rule_id)
                .chain(not_evaluated.iter().map(|entry| entry.rule_id)),
        ));
        append_markdown_not_evaluated(&mut output, not_evaluated);
        output
    }

    /// Rule titles for the cited rules, listed once rather than under every
    /// occurrence of the rule.
    fn markdown_rules_catalogue<'a>(rule_ids: impl Iterator<Item = &'a str>) -> String {
        let mut seen = std::collections::BTreeSet::new();
        let mut output = String::new();
        for rule_id in rule_ids {
            if !seen.insert(rule_id) {
                continue;
            }
            let Some(title) = registry::rule_title(rule_id) else {
                continue;
            };
            output.push_str(&format!(
                "- `{}` — {}\n",
                markdown_code(rule_id),
                markdown_escape(title)
            ));
        }
        if output.is_empty() {
            return output;
        }
        format!("\n## Rules\n\n{output}")
    }

    /// Render findings and structured conservative-analysis evidence.
    pub(crate) fn markdown_outcome(
        outcome: &AnalysisOutcome<ReportFinding>,
        not_evaluated: &[crate::_internal::report::violations::NotEvaluated],
    ) -> String {
        let mut output =
            Self::markdown_report(&outcome.findings, &outcome.confidence, not_evaluated);
        append_markdown_evidence(&mut output, &outcome.evidence);
        output
    }

    pub(crate) fn should_halt(violations: &[Violation]) -> bool {
        compute_verdict(violations) == Verdict::Halt
    }

    /// Render the human report, grouping violations that share a SQL statement
    /// and object under one primary finding.
    pub(crate) fn print_report(
        violations: &[Violation],
        confidence: &Confidence,
        not_evaluated: &[crate::_internal::report::violations::NotEvaluated],
        no_color_flag: bool,
    ) -> bool {
        let mut tier1 = 0usize;
        let mut tier2 = 0usize;
        let mut tier3 = 0usize;

        for v in violations {
            match v.tier {
                ViolationTier::Tier1 => tier1 += 1,
                ViolationTier::Tier2 => tier2 += 1,
                ViolationTier::Tier3 => tier3 += 1,
            }
        }

        let verdict = compute_verdict_with(violations, not_evaluated);
        let conf_str = match confidence {
            Confidence::Exact => "Exact",
            Confidence::Tainted => "Tainted",
        };

        let width = terminal_width();

        // Three borderless columns so the fields spread evenly instead of
        // bunching left; UTF8_BORDERS_ONLY keeps the edges clean.
        let mut header_table = Table::new();
        header_table.load_style(comfy_table::presets::UTF8_BORDERS_ONLY);
        header_table.set_content_arrangement(comfy_table::ContentArrangement::DynamicFullWidth);
        header_table.set_width(width as u16);
        header_table.set_header(vec!["safe-migrate lint", "", ""]);
        header_table.add_row(vec![
            format!("Verdict: {}", verdict.label()),
            format!("Confidence: {}", conf_str),
            String::new(),
        ]);
        header_table.add_row(vec![
            format!("HALT: {}", tier1),
            format!("WARN: {}", tier2),
            format!("SAFE: {}", tier3),
        ]);
        use std::fmt::Write as _;
        use std::io::Write as _;

        let mut buf = String::new();
        let _ = writeln!(buf, "{}", header_table);

        if violations.is_empty() {
            let _ = writeln!(buf, "\n  No violations detected.\n");
            let _ = write!(buf, "{}", human_not_evaluated(not_evaluated));
            if not_evaluated.is_empty() {
                let mut stdout = std::io::stdout().lock();
                let _ = stdout.write_all(buf.as_bytes());
                return false;
            }
        } else {
            let _ = writeln!(buf);

            let sep_width = (width as f32 * 0.82) as usize;

            let groups = group_violations_by_severity(violations);

            // Resolve styling once; asking the terminal per finding would repeat the
            // syscall for every row.
            let color = !no_color(no_color_flag);

            for (gi, (primary_idx, secondary_idxs)) in groups.iter().enumerate() {
                let v = &violations[*primary_idx];
                let tier_str = tier_label_with_color(&v.tier, color);

                let descriptor = registry::find_primary_rule(v.rule_id);
                let rule_label = descriptor
                    .map(|descriptor| format!("{} ({})", descriptor.title, v.rule_id))
                    .unwrap_or_else(|| v.rule_id.to_string());
                let _ = writeln!(buf, " [{}] {}", tier_str, rule_label);

                let display_name = match &v.object_kind {
                    crate::_internal::report::violations::ObjectKind::Database
                    | crate::_internal::report::violations::ObjectKind::Role
                    | crate::_internal::report::violations::ObjectKind::Publication => {
                        let step1 = if let Some(idx) = v.object_name.find('.') {
                            &v.object_name[idx + 1..]
                        } else {
                            &v.object_name
                        };
                        step1
                            .strip_suffix(" (inferred)")
                            .unwrap_or(step1)
                            .to_string()
                    }
                    _ => v.object_name.clone(),
                };

                if v.object_kind == crate::_internal::report::violations::ObjectKind::Unknown {
                    let _ = writeln!(buf, "   object : {}", terminal_inline(&display_name));
                } else {
                    let _ = writeln!(
                        buf,
                        "   object : {} {}",
                        v.object_kind,
                        terminal_inline(&display_name)
                    );
                }

                let _ = writeln!(buf, "   reason : {}", terminal_inline(&v.reason));

                let clean_recipe = v
                    .recipe
                    .lines()
                    .map(|l| l.trim())
                    .filter(|l| !l.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ");
                let _ = writeln!(buf, "   recipe : {}", terminal_inline(&clean_recipe));

                if let Some(sql) = &v.sql {
                    let sql_trimmed = sql.trim();
                    if !sql_trimmed.is_empty() {
                        let _ = writeln!(buf, "   sql    : {}", terminal_block(sql_trimmed));
                    }
                }

                for &sec_idx in secondary_idxs {
                    let sv = &violations[sec_idx];
                    let _ = writeln!(
                        buf,
                        "   also   : [{}] {}",
                        tier_label_with_color(&sv.tier, color),
                        sv.rule_id
                    );
                }

                if gi < groups.len() - 1 {
                    let _ = writeln!(buf);
                    let _ = writeln!(buf, " {}", "─".repeat(sep_width));
                    let _ = writeln!(buf);
                }
            }

            let _ = writeln!(buf);
            let _ = write!(buf, "{}", human_not_evaluated(not_evaluated));
        }

        let mut summary_table = Table::new();
        summary_table.load_style(comfy_table::presets::UTF8_BORDERS_ONLY);
        summary_table.set_content_arrangement(comfy_table::ContentArrangement::DynamicFullWidth);
        summary_table.set_width(width as u16);
        summary_table.set_header(vec!["SUMMARY", ""]);
        summary_table.add_row(vec!["Verdict", &format!(": {}", verdict.label())]);
        summary_table.add_row(vec![
            "Recommendation",
            &format!(": {}", verdict.recommendation(confidence)),
        ]);
        summary_table.add_row(vec!["HALT (Tier 1)", &format!(": {}", tier1)]);
        summary_table.add_row(vec!["WARN (Tier 2)", &format!(": {}", tier2)]);
        summary_table.add_row(vec!["SAFE (Tier 3)", &format!(": {}", tier3)]);
        let _ = writeln!(buf, "{}", summary_table);

        let mut stdout = std::io::stdout().lock();
        let _ = stdout.write_all(buf.as_bytes());

        Self::should_halt(violations)
    }

    /// Print findings and a compact, deterministic evidence summary.
    pub(crate) fn print_outcome(
        outcome: &AnalysisOutcome<ReportFinding>,
        not_evaluated: &[crate::_internal::report::violations::NotEvaluated],
        no_color_flag: bool,
    ) -> bool {
        let violations: Vec<_> = outcome
            .findings
            .iter()
            .map(|finding| finding.violation.clone())
            .collect();
        let should_halt = Self::print_report(
            &violations,
            &outcome.confidence,
            not_evaluated,
            no_color_flag,
        );
        if !outcome.evidence.is_empty() {
            use std::fmt::Write as _;
            use std::io::Write as _;
            let mut buf = String::new();
            let _ = writeln!(buf, "Analysis evidence:");
            for evidence in &outcome.evidence {
                let location = evidence
                    .location
                    .as_ref()
                    .map_or_else(String::new, |location| {
                        format!(
                            " ({} statement {})",
                            terminal_inline(&location.file),
                            location.statement_index
                        )
                    });
                let _ = writeln!(buf, "  - {}{}", terminal_inline(evidence.summary), location);
            }
            let _ = writeln!(buf);
            let mut stdout = std::io::stdout().lock();
            let _ = stdout.write_all(buf.as_bytes());
        }
        should_halt
    }
}

/// Rules skipped for the same reason and sharing the same remedy, so the
/// remedy is stated once rather than once per rule.
struct NotEvaluatedGroup<'a> {
    cause: &'static str,
    recipe: &'a str,
    rules: Vec<(&'static str, &'a ViolationTier)>,
}

/// Group in first-seen order, so the output stays byte-stable.
fn group_not_evaluated(not_evaluated: &[NotEvaluated]) -> Vec<NotEvaluatedGroup<'_>> {
    let mut groups: Vec<NotEvaluatedGroup<'_>> = Vec::new();
    for entry in not_evaluated {
        let cause = entry.cause.as_str();
        match groups
            .iter_mut()
            .find(|group| group.cause == cause && group.recipe == entry.recipe.as_str())
        {
            Some(group) => group.rules.push((entry.rule_id, &entry.tier)),
            None => groups.push(NotEvaluatedGroup {
                cause,
                recipe: entry.recipe.as_str(),
                rules: vec![(entry.rule_id, &entry.tier)],
            }),
        }
    }
    groups
}

fn format_rule_summary_markdown(rules: &[(&'static str, &ViolationTier)]) -> String {
    if rules.len() <= 3 {
        rules
            .iter()
            .map(|(rule_id, tier)| format!("`{}` ({:?})", markdown_code(rule_id), tier))
            .collect::<Vec<_>>()
            .join("<br>")
    } else {
        let mut t1 = 0;
        let mut t2 = 0;
        let mut t3 = 0;
        for (_, tier) in rules {
            match tier {
                ViolationTier::Tier1 => t1 += 1,
                ViolationTier::Tier2 => t2 += 1,
                ViolationTier::Tier3 => t3 += 1,
            }
        }
        let mut parts = Vec::new();
        if t1 > 0 {
            parts.push(format!("{t1} Tier 1"));
        }
        if t2 > 0 {
            parts.push(format!("{t2} Tier 2"));
        }
        if t3 > 0 {
            parts.push(format!("{t3} Tier 3"));
        }
        format!("{} rules ({})", rules.len(), parts.join(", "))
    }
}

fn format_rule_summary_terminal(rules: &[(&'static str, &ViolationTier)]) -> String {
    if rules.len() <= 3 {
        rules
            .iter()
            .map(|(rule_id, tier)| format!("{} [{:?}]", terminal_inline(rule_id), tier))
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        let mut t1 = 0;
        let mut t2 = 0;
        let mut t3 = 0;
        for (_, tier) in rules {
            match tier {
                ViolationTier::Tier1 => t1 += 1,
                ViolationTier::Tier2 => t2 += 1,
                ViolationTier::Tier3 => t3 += 1,
            }
        }
        let mut parts = Vec::new();
        if t1 > 0 {
            parts.push(format!("{t1} Tier 1"));
        }
        if t2 > 0 {
            parts.push(format!("{t2} Tier 2"));
        }
        if t3 > 0 {
            parts.push(format!("{t3} Tier 3"));
        }
        format!("{} rules skipped ({})", rules.len(), parts.join(", "))
    }
}

fn append_markdown_not_evaluated(output: &mut String, not_evaluated: &[NotEvaluated]) {
    if not_evaluated.is_empty() {
        return;
    }
    let groups = group_not_evaluated(not_evaluated);
    let total = not_evaluated.len();
    let (checks, verb) = if total == 1 {
        ("check", "was")
    } else {
        ("checks", "were")
    };
    output.push_str("\n## Not evaluated\n\n");
    // The count stays visible; the repeated detail is one click away.
    output.push_str(&format!(
        "<details>\n<summary>{total} {checks} {verb} not evaluated — expand for the \
causes, rules, and remedies.</summary>\n\n"
    ));
    output.push_str("| Cause | Rules | Remedy |\n| --- | --- | --- |\n");
    for group in groups {
        let rules = format_rule_summary_markdown(&group.rules);
        output.push_str(&format!(
            "| `{}` | {} | {} |\n",
            markdown_code(group.cause),
            rules,
            markdown_escape(group.recipe)
        ));
    }
    output.push_str("\n</details>\n");
}

/// Human rendering of skipped checks, shared by the report and interactive viewer.
pub(crate) fn human_not_evaluated(not_evaluated: &[NotEvaluated]) -> String {
    if not_evaluated.is_empty() {
        return String::new();
    }
    let groups = group_not_evaluated(not_evaluated);
    let mut output = format!(" Checks not evaluated ({}):\n", not_evaluated.len());
    for group in groups {
        output.push_str(&format!("   - {}\n", terminal_inline(group.cause)));
        let rules = format_rule_summary_terminal(&group.rules);
        output.push_str(&format!("       rules  : {rules}\n"));
        output.push_str(&format!(
            "       remedy : {}\n",
            terminal_inline(group.recipe)
        ));
    }
    output.push('\n');
    output
}

fn append_markdown_evidence(output: &mut String, evidence: &[EvidenceRecord]) {
    if evidence.is_empty() {
        return;
    }
    output.push_str("\n## Analysis evidence\n");
    for record in evidence {
        output.push_str(&format!(
            "\n- `{}`: {}",
            record.code.as_str(),
            markdown_escape(record.summary)
        ));
        if let Some(location) = &record.location {
            output.push_str(&format!(
                " (`{}` statement {})",
                markdown_code(&location.file),
                location.statement_index
            ));
        }
    }
    output.push('\n');
}

fn markdown_tier_label(tier: &ViolationTier) -> &'static str {
    match tier {
        ViolationTier::Tier1 => "HALT",
        ViolationTier::Tier2 => "WARN",
        ViolationTier::Tier3 => "SAFE",
    }
}

fn markdown_escape(value: &str) -> String {
    markdown_inline_text(value)
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('<', "\\<")
        .replace('>', "\\>")
}

fn markdown_code(value: &str) -> String {
    markdown_inline_text(value).replace('`', "'")
}

fn markdown_inline_text(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\r' | '\n' => output.push(' '),
            character if character.is_control() => output.extend(character.escape_default()),
            character => output.push(character),
        }
    }
    output
}

fn markdown_sql_block(sql: &str) -> String {
    let sql = markdown_block_text(sql);
    let longest_backtick_run = sql
        .split(|character| character != '`')
        .map(str::len)
        .max()
        .unwrap_or(0);
    let fence = "`".repeat(longest_backtick_run.max(2) + 1);
    format!("\n{fence}sql\n{sql}\n{fence}\n")
}

fn markdown_block_text(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        if matches!(character, '\n' | '\t') {
            output.push(character);
        } else if character.is_control() {
            output.extend(character.escape_default());
        } else {
            output.push(character);
        }
    }
    output
}

pub(super) fn terminal_inline(value: &str) -> String {
    terminal_text(value, false)
}

pub(super) fn terminal_block(value: &str) -> String {
    terminal_text(value, true)
}

fn terminal_text(value: &str, preserve_layout: bool) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        if preserve_layout && matches!(character, '\n' | '\t') {
            output.push(character);
        } else if character.is_control() {
            output.extend(character.escape_default());
        } else {
            output.push(character);
        }
    }
    output
}

#[cfg(test)]
mod single_pass_json_tests {
    use super::*;
    use crate::_internal::analysis::evidence::{EvidenceCode, EvidenceRecord, EvidenceScope};
    use crate::_internal::report::violations::{NotEvaluated, ObjectKind, SourceLocation};
    use crate::api::Certainty;

    #[test]
    fn json_outcome_with_locations_single_pass_preserves_contract_fields() {
        let violation = Violation {
            source_range: None,
            rule_id: "require-lock-timeout",
            object_kind: ObjectKind::Table,
            object_name: "public.users".to_string(),
            tier: ViolationTier::Tier2,
            reason: "Missing lock_timeout".to_string(),
            recipe: "SET lock_timeout = '2s';",
            dedup_key: None,
            sql: Some("ALTER TABLE users ADD COLUMN bio text;".to_string()),
        };
        let finding = ReportFinding {
            violation,
            certainty: Certainty::Exact,
            location: Some(SourceLocation {
                file: "001_add_bio.sql".to_string(),
                line: 1,
                column: 1,
            }),
            statement_index: Some(0),
        };
        let evidence = vec![EvidenceRecord::new(
            EvidenceCode::BaselineUnavailable,
            EvidenceScope::Chain,
        )];
        let outcome = AnalysisOutcome::new(vec![finding], Confidence::Exact, evidence);
        let not_evaluated = vec![NotEvaluated {
            rule_id: "require-concurrent-index",
            tier: ViolationTier::Tier1,
            cause: EvidenceCode::BaselineUnavailable,
            sql: None,
            recipe: "Run safe-migrate sync".to_string(),
            missing_schemas: Vec::new(),
        }];

        let report = Reporter::json_outcome_with_locations(&outcome, &not_evaluated);
        assert_eq!(report["schema_version"], Reporter::JSON_SCHEMA_VERSION);
        assert_eq!(report["confidence"], "Exact");
        assert_eq!(report["verdict"], "CAUTIOUS");
        assert_eq!(report["summary"]["total"], 1);
        assert_eq!(report["summary"]["tier2"], 1);
        assert_eq!(report["evidence"].as_array().map(Vec::len), Some(1));
        assert_eq!(report["violations"].as_array().map(Vec::len), Some(1));
        assert_eq!(
            report["violations"][0]["location"]["file"],
            "001_add_bio.sql"
        );
        assert!(report["rules"]["require-lock-timeout"].is_string());
        assert!(report["rules"]["require-concurrent-index"].is_string());
        assert_eq!(report["not_evaluated"].as_array().map(Vec::len), Some(1));
    }
}
