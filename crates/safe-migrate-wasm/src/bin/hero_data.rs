//! Build-time generator for the Home page's pre-computed Hero Workbench JSON.
//!
//! Runs `safe-migrate-wasm` natively across the 3 cache-reactive Hero scenarios
//! and all 7 baseline states (`none`, `demo_50`..`demo_10m`) so the landing page
//! renders exact, zero-drift CLI verdicts in <16ms without waiting on WASM.

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    use serde::Serialize;

    #[derive(Serialize)]
    struct ScenarioSpec {
        id: &'static str,
        label: &'static str,
        filename: &'static str,
        caption: &'static str,
        sql: &'static str,
    }

    #[derive(Serialize)]
    struct StopMeta {
        id: &'static str,
        label: &'static str,
        rows: Option<u64>,
    }

    #[derive(Serialize)]
    struct ViolationSummary {
        rule_id: String,
        tier: String,
        certainty: String,
        reason: String,
        recipe: Option<String>,
        line: Option<u64>,
    }

    #[derive(Serialize)]
    struct NotEvaluatedItem {
        label: String,
        reason: String,
    }

    #[derive(Serialize)]
    struct RunSnapshot {
        verdict: String,
        confidence: String,
        should_halt: bool,
        exit_code: u8,
        recommendation: String,
        violations: Vec<ViolationSummary>,
        not_evaluated: Vec<NotEvaluatedItem>,
        markdown: String,
    }

    #[derive(Serialize)]
    struct ScenarioOutput {
        id: &'static str,
        label: &'static str,
        filename: &'static str,
        caption: &'static str,
        sql: &'static str,
        runs: std::collections::BTreeMap<String, RunSnapshot>,
    }

    #[derive(Serialize)]
    struct HeroPayload {
        pg_version: u32,
        stops: Vec<StopMeta>,
        scenarios: Vec<ScenarioOutput>,
    }

    let stops = vec![
        StopMeta {
            id: "none",
            label: "--no-cache",
            rows: None,
        },
        StopMeta {
            id: "demo_50",
            label: "50 rows",
            rows: Some(50),
        },
        StopMeta {
            id: "demo_1k",
            label: "1k rows",
            rows: Some(1_000),
        },
        StopMeta {
            id: "demo_50k",
            label: "50k rows",
            rows: Some(50_000),
        },
        StopMeta {
            id: "demo_100k",
            label: "100k rows",
            rows: Some(100_000),
        },
        StopMeta {
            id: "demo_1m",
            label: "1M rows",
            rows: Some(1_000_000),
        },
        StopMeta {
            id: "demo_10m",
            label: "10M rows",
            rows: Some(10_000_000),
        },
    ];

    let specs = vec![
        ScenarioSpec {
            id: "create-index",
            label: "CREATE INDEX",
            filename: "001_add_orders_user_idx.sql",
            caption: "A non-concurrent index on a 50-row table still queues behind active writers (set lock_timeout), whereas 100k+ rows stall writes for seconds to minutes.",
            sql: "SET lock_timeout = '2s';\nSET statement_timeout = '5s';\nCREATE INDEX orders_user_id_idx ON public.orders (user_id);",
        },
        ScenarioSpec {
            id: "bulk-update",
            label: "Unindexed UPDATE",
            filename: "002_archive_pending_orders.sql",
            caption: "Backfilling rows in one statement is harmless on a tiny table and locks up at 100k+ rows.",
            sql: "SET lock_timeout = '2s';\nSET statement_timeout = '5s';\nUPDATE public.orders SET status = 'archived' WHERE status = 'pending';",
        },
        ScenarioSpec {
            id: "alter-column-type",
            label: "ALTER COLUMN TYPE",
            filename: "003_widen_total_cents.sql",
            caption: "Changing int to bigint rewrites the table under ACCESS EXCLUSIVE and needs explicit timeouts.",
            sql: "ALTER TABLE public.orders ALTER COLUMN total_cents TYPE bigint;",
        },
    ];

    let pg_version = 16_u32;
    let mut scenarios = Vec::with_capacity(specs.len());

    for spec in specs {
        let mut runs = std::collections::BTreeMap::new();
        for stop in &stops {
            let req = serde_json::json!({
                "sql": spec.sql,
                "filename": spec.filename,
                "preset": stop.id,
                "pg_version": pg_version,
            });
            let raw = safe_migrate_wasm::analyze_request_json(&req.to_string())
                .unwrap_or_else(|e| panic!("hero_data failed for {}/{}: {e}", spec.id, stop.id));
            let parsed: serde_json::Value =
                serde_json::from_str(&raw).expect("analyze_request_json emits valid JSON");

            let verdict = parsed["verdict"].as_str().unwrap_or("UNKNOWN").to_string();
            let should_halt = parsed["should_halt"].as_bool().unwrap_or(false);
            let recommendation = parsed["recommendation"].as_str().unwrap_or("").to_string();
            let markdown = parsed["markdown"].as_str().unwrap_or("").to_string();

            let report = &parsed["report_json"];
            let confidence = report["confidence"]
                .as_str()
                .unwrap_or("Unknown")
                .to_string();
            let violations = report["violations"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|v| ViolationSummary {
                            rule_id: v["rule_id"].as_str().unwrap_or("").to_string(),
                            tier: v["tier"].as_str().unwrap_or("").to_string(),
                            certainty: v["certainty"].as_str().unwrap_or("").to_string(),
                            reason: v["reason"].as_str().unwrap_or("").to_string(),
                            recipe: v["recipe"].as_str().map(ToOwned::to_owned),
                            line: v["location"]["line"].as_u64(),
                        })
                        .collect()
                })
                .unwrap_or_default();

            let not_evaluated = report["not_evaluated"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|item| {
                            if let Some(s) = item.as_str() {
                                NotEvaluatedItem {
                                    label: s.to_string(),
                                    reason: String::new(),
                                }
                            } else {
                                let label = item["rule_id"]
                                    .as_str()
                                    .or_else(|| item["check"].as_str())
                                    .or_else(|| item["name"].as_str())
                                    .unwrap_or("check")
                                    .to_string();
                                let reason = match (item["cause"].as_str(), item["recipe"].as_str())
                                {
                                    (Some(cause), Some(recipe)) if !recipe.is_empty() => {
                                        format!("{cause} - {recipe}")
                                    }
                                    (Some(cause), _) => cause.to_string(),
                                    (None, Some(recipe)) => recipe.to_string(),
                                    (None, None) => item["reason"]
                                        .as_str()
                                        .or_else(|| item["summary"].as_str())
                                        .unwrap_or("")
                                        .to_string(),
                                };
                                NotEvaluatedItem { label, reason }
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();

            runs.insert(
                stop.id.to_string(),
                RunSnapshot {
                    verdict,
                    confidence,
                    should_halt,
                    exit_code: if should_halt { 2 } else { 0 },
                    recommendation,
                    violations,
                    not_evaluated,
                    markdown,
                },
            );
        }

        scenarios.push(ScenarioOutput {
            id: spec.id,
            label: spec.label,
            filename: spec.filename,
            caption: spec.caption,
            sql: spec.sql,
            runs,
        });
    }

    let payload = HeroPayload {
        pg_version,
        stops,
        scenarios,
    };

    println!(
        "{}",
        serde_json::to_string_pretty(&payload).expect("hero payload serializes")
    );
}

#[cfg(target_arch = "wasm32")]
fn main() {}
