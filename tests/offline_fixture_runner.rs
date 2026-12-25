use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::_internal::analysis::state::AnalysisState;
use crate::_internal::db::cache::{CACHE_MAGIC, DbCache, DbCacheVersioned};
use crate::_internal::engine::engine::SafeMigrateEngine;
use crate::_internal::report::violations::{Violation, ViolationTier};
use crate::api::Config;

#[derive(Debug, Default)]
struct FixtureDirectives {
    expect: Vec<(String, Option<ViolationTier>)>,
    forbid: Vec<String>,
    pg_min: Option<u32>,
    pg_max: Option<u32>,
    pg_versions: Vec<u32>,
}

fn parse_tier(token: &str) -> Option<ViolationTier> {
    match token {
        "Tier1" | "tier1" => Some(ViolationTier::Tier1),
        "Tier2" | "tier2" => Some(ViolationTier::Tier2),
        "Tier3" | "tier3" => Some(ViolationTier::Tier3),
        _ => None,
    }
}

fn parse_pg_major(token: &str) -> Result<u32, String> {
    let raw: u32 = token
        .trim()
        .parse()
        .map_err(|_| format!("invalid PG version '{token}'"))?;
    if raw < 100 { Ok(raw * 10_000) } else { Ok(raw) }
}

fn parse_directives(sql: &str) -> Result<FixtureDirectives, String> {
    let mut directives = FixtureDirectives::default();
    for line in sql.lines() {
        let trimmed = line.trim();
        let Some(comment) = trimmed.strip_prefix("--") else {
            if !trimmed.is_empty() {
                break;
            }
            continue;
        };
        let comment = comment.trim();
        if let Some(rest) = comment.strip_prefix("expect:") {
            let mut parts = rest.split_whitespace();
            let rule_id = parts
                .next()
                .ok_or_else(|| "missing rule id after '-- expect:'".to_string())?;
            let tier = match parts.next() {
                Some(tok) => Some(
                    parse_tier(tok)
                        .ok_or_else(|| format!("invalid tier '{tok}' in '-- expect:'"))?,
                ),
                None => None,
            };
            directives.expect.push((rule_id.to_string(), tier));
        } else if let Some(rest) = comment.strip_prefix("forbid:") {
            for rule_id in rest.split_whitespace() {
                directives.forbid.push(rule_id.to_string());
            }
        } else if let Some(rest) = comment.strip_prefix("pg-min:") {
            directives.pg_min = Some(parse_pg_major(rest)?);
        } else if let Some(rest) = comment.strip_prefix("pg-max:") {
            directives.pg_max = Some(parse_pg_major(rest)?);
        } else if let Some(rest) = comment.strip_prefix("pg-version:") {
            for tok in rest.split(|c: char| c == ',' || c.is_whitespace()) {
                if !tok.is_empty() {
                    directives.pg_versions.push(parse_pg_major(tok)?);
                }
            }
        }
    }
    Ok(directives)
}

fn load_frozen_v15_cache(path: &Path) -> DbCache {
    let raw = fs::read(path)
        .unwrap_or_else(|err| panic!("failed to read frozen cache {}: {err}", path.display()));
    let bytes = zstd::stream::decode_all(raw.as_slice()).unwrap_or_else(|err| {
        panic!(
            "failed to decompress frozen cache {}: {err}",
            path.display()
        )
    });
    let payload = bytes.strip_prefix(CACHE_MAGIC).unwrap_or_else(|| {
        panic!(
            "frozen cache {} does not start with V15 magic {:?}",
            path.display(),
            std::str::from_utf8(CACHE_MAGIC).unwrap_or("SMCACHE15")
        )
    });
    let cfg = bincode::config::standard().with_variable_int_encoding();
    let versioned: DbCacheVersioned = bincode::serde::decode_from_slice(payload, cfg)
        .unwrap_or_else(|err| panic!("failed to decode frozen V15 cache: {err}"))
        .0;
    versioned
        .into_cache()
        .unwrap_or_else(|err| panic!("frozen V15 cache failed validation: {err}"))
}

fn rule_id_from_dir(dir_name: &str) -> String {
    if let Some(rest) = dir_name.strip_prefix("rule_")
        && let Some((_, rule_id)) = rest.split_once('_')
    {
        return rule_id.to_string();
    }
    dir_name.to_string()
}

fn sorted_sql_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", dir.display()))
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            if path.extension().and_then(|e| e.to_str()) == Some("sql") {
                Some(path)
            } else {
                None
            }
        })
        .collect();
    files.sort();
    files
}

fn validate_violation_contract(label: &str, violations: &[Violation], failures: &mut Vec<String>) {
    for v in violations {
        if v.rule_id.trim().is_empty() {
            failures.push(format!("{label}: violation has empty rule_id"));
        }
        if v.reason.trim().is_empty() {
            failures.push(format!("{label}: rule '{}' has empty reason", v.rule_id));
        }
        if v.recipe.trim().is_empty() {
            failures.push(format!("{label}: rule '{}' has empty recipe", v.rule_id));
        }
    }
}

fn eval_pg_versions(directives: &FixtureDirectives, default_ver: u32) -> Vec<u32> {
    if !directives.pg_versions.is_empty() {
        return directives.pg_versions.clone();
    }
    if directives.pg_min.is_none() && directives.pg_max.is_none() {
        return vec![default_ver];
    }
    let min_v = directives.pg_min.unwrap_or(140_000);
    let max_v = directives.pg_max.unwrap_or(180_000);
    let mut versions = Vec::new();
    for major in 14u32..=18 {
        let v = major * 10_000;
        if v >= min_v && v <= max_v {
            versions.push(v);
        }
    }
    assert!(
        !versions.is_empty(),
        "fixture pg-min ({:?}) / pg-max ({:?}) selected zero supported PG 14-19 versions",
        directives.pg_min,
        directives.pg_max
    );
    versions
}

#[test]
fn offline_cached_fixture_corpus_matches_rule_contract() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("live_tests");
    let cache_path = root.join(".safe-migrate.cache");
    let baseline = load_frozen_v15_cache(&cache_path);
    let default_pg_ver = baseline.pg_version_num.unwrap_or(160_000);
    let default_engine = SafeMigrateEngine::new(Config::default());

    let mut rule_dirs: Vec<PathBuf> = fs::read_dir(&root)
        .expect("read live_tests/")
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            let name = path.file_name()?.to_str()?;
            if path.is_dir() && name.starts_with("rule_") {
                Some(path)
            } else {
                None
            }
        })
        .collect();
    rule_dirs.sort();
    assert!(
        !rule_dirs.is_empty(),
        "no rule_* directories in live_tests/"
    );

    let mut total_checked = 0usize;
    let mut failures = Vec::new();

    for dir in &rule_dirs {
        let dir_name = dir.file_name().unwrap().to_str().unwrap();
        let dir_rule = rule_id_from_dir(dir_name);
        let opt_in_engine = crate::_internal::rules::registry::find_primary_rule(dir_rule.as_str())
            .filter(|desc| !desc.default_enabled)
            .map(|desc| {
                let mut cfg = Config::default();
                cfg.rules.insert(
                    desc.id.to_string(),
                    crate::api::config::RuleConfig::new().disabled(false),
                );
                SafeMigrateEngine::new(cfg)
            });
        let engine = opt_in_engine.as_ref().unwrap_or(&default_engine);
        let files = sorted_sql_files(dir);
        assert!(
            !files.is_empty(),
            "rule directory {dir_name} contains no .sql fixtures"
        );

        for file in &files {
            let fname = file.file_name().unwrap().to_str().unwrap();
            let label = format!("{dir_name}/{fname}");
            let sql = fs::read_to_string(file).expect("read fixture SQL");
            let directives = match parse_directives(&sql) {
                Ok(d) => d,
                Err(err) => {
                    failures.push(format!("{label}: {err}"));
                    continue;
                }
            };

            let is_safe = fname.starts_with("safe_");
            let is_registered_rule =
                crate::_internal::rules::registry::rule_title(dir_rule.as_str()).is_some();
            for pg_ver in eval_pg_versions(&directives, default_pg_ver) {
                let mut cache = if is_registered_rule {
                    baseline.clone()
                } else {
                    DbCache::new()
                };
                cache.pg_version_num = Some(pg_ver);
                let mut state = AnalysisState::new(cache);
                let violations = match engine.analyze(&sql, &mut state) {
                    Ok(v) => v,
                    Err(err) => {
                        failures.push(format!("{label} (PG {pg_ver}): analyze failed: {err:?}"));
                        continue;
                    }
                };
                validate_violation_contract(&label, &violations, &mut failures);
                let fired_ids: BTreeSet<&str> = violations.iter().map(|v| v.rule_id).collect();

                if directives.expect.is_empty() && directives.forbid.is_empty() {
                    if !is_registered_rule {
                        // Differential-only suites (e.g. rule_30_partition_bounds, rule_32_alter-index)
                        // validate catalog parity against live PG; ensure zero partition-overlap /
                        // strategy-mismatch errors and zero panics/parse failures offline.
                        let bad: Vec<&str> = violations
                            .iter()
                            .filter(|v| {
                                matches!(
                                    v.rule_id,
                                    "partition-overlap" | "partition-strategy-mismatch"
                                )
                            })
                            .map(|v| v.rule_id)
                            .collect();
                        if !bad.is_empty() {
                            failures.push(format!(
                                "{label} (PG {pg_ver}): differential fixture unexpectedly fired {bad:?}"
                            ));
                        }
                    } else if is_safe {
                        // Pending-detach FINALIZE fixtures require a live crashed DETACH CONCURRENTLY
                        // state seeded by live_differential_harness; against the static frozen cache,
                        // DETACH ... FINALIZE must report chain-conflict.
                        let requires_live_pending_detach = matches!(
                            fname,
                            "safe_052_crashed_detach_finalize.sql"
                                | "safe_053_cancelled_detach_finalize.sql"
                        );
                        if requires_live_pending_detach {
                            if !fired_ids.contains("chain-conflict") {
                                failures.push(format!(
                                    "{label} (PG {pg_ver}): expected chain-conflict without live pending-detach setup (got {fired_ids:?})"
                                ));
                            }
                        } else if fired_ids.contains(dir_rule.as_str()) {
                            failures.push(format!(
                                "{label} (PG {pg_ver}): safe fixture unexpectedly fired '{dir_rule}' (got {fired_ids:?})"
                            ));
                        }
                    } else if !fired_ids.contains(dir_rule.as_str()) {
                        failures.push(format!(
                            "{label} (PG {pg_ver}): missed expected '{dir_rule}' (got {fired_ids:?})"
                        ));
                    }
                } else {
                    for (expected_rule, expected_tier) in &directives.expect {
                        let matched = violations.iter().any(|v| {
                            v.rule_id == expected_rule.as_str()
                                && expected_tier.as_ref().is_none_or(|t| &v.tier == t)
                        });
                        if !matched {
                            failures.push(format!(
                                "{label} (PG {pg_ver}): missed expected '{expected_rule}' tier={expected_tier:?} (got {fired_ids:?})"
                            ));
                        }
                    }
                    for forbidden in &directives.forbid {
                        if fired_ids.contains(forbidden.as_str()) {
                            failures.push(format!(
                                "{label} (PG {pg_ver}): fired forbidden rule '{forbidden}' (got {fired_ids:?})"
                            ));
                        }
                    }
                }
                total_checked += 1;
            }
        }
    }

    assert!(
        failures.is_empty(),
        "offline fixture corpus had {} failure(s) out of {} checks:\n{}",
        failures.len(),
        total_checked,
        failures.join("\n")
    );
    assert!(
        total_checked >= 560,
        "expected at least 560 offline fixture checks, ran {total_checked}"
    );
}

#[test]
fn every_primary_rule_has_a_live_tests_directory() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("live_tests");
    let covered: BTreeSet<String> = fs::read_dir(&root)
        .expect("read live_tests/")
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            let name = path.file_name()?.to_str()?;
            if path.is_dir() && name.starts_with("rule_") {
                Some(rule_id_from_dir(name))
            } else {
                None
            }
        })
        .collect();
    let missing: Vec<&str> = crate::_internal::rules::registry::primary_rule_ids()
        .filter(|id| !covered.contains(*id))
        .collect();
    assert!(
        missing.is_empty(),
        "live_tests/ is missing fixture directories for primary rule(s): {missing:?}"
    );
}

#[test]
fn offline_pg_version_matrix_gates_match_postgresql_releases() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("live_tests");
    let baseline = load_frozen_v15_cache(&root.join(".safe-migrate.cache"));
    let engine = SafeMigrateEngine::new(Config::default());

    let run_rules = |pg_ver: u32, sql: &str| -> BTreeSet<String> {
        let mut cache = baseline.clone();
        cache.pg_version_num = Some(pg_ver);
        let mut state = AnalysisState::new(cache);
        engine
            .analyze(sql, &mut state)
            .expect("analyze PG matrix SQL")
            .into_iter()
            .map(|v| v.rule_id.to_string())
            .collect()
    };

    // 1. PG 15+: publication column lists & row filters (ALTER PUBLICATION ... SET TABLE (cols)).
    //    On PG 14, PG 15+ publication-column-list rules must stay silent; on PG 15-18 they evaluate.
    let col_list_sql = "CREATE PUBLICATION sm_mat_pub FOR TABLE test_table (name);";
    for pg_ver in [140_000, 150_000, 160_000, 170_000, 180_000] {
        let rules = run_rules(pg_ver, col_list_sql);
        if pg_ver < 150_000 {
            assert!(
                !rules.contains("replica-identity-column-mismatch"),
                "PG {pg_ver} must not fire PG 15+ replica-identity-column-mismatch: {rules:?}"
            );
        } else {
            assert!(
                rules.contains("replica-identity-column-mismatch"),
                "PG {pg_ver} must fire replica-identity-column-mismatch: {rules:?}"
            );
        }
    }

    // 2. PG 17+: ALTER TABLE ... ALTER COLUMN ... SET EXPRESSION AS is valid on PG 17-18,
    //    rejected as unsupported on PG 14-16.
    let set_expr_sql = "        CREATE TABLE sm_core.sm_mat_gen (
            base integer,
            calculated integer GENERATED ALWAYS AS (base * 2) STORED
        );
        ALTER TABLE sm_core.sm_mat_gen
            ALTER COLUMN calculated SET EXPRESSION AS (base * 3);";
    for pg_ver in [140_000, 150_000, 160_000, 170_000, 180_000] {
        let rules = run_rules(pg_ver, set_expr_sql);
        if pg_ver < 170_000 {
            assert!(
                rules.contains("chain-conflict"),
                "PG {pg_ver} must reject PG 17+ SET EXPRESSION AS: {rules:?}"
            );
        } else {
            assert!(
                !rules.contains("chain-conflict"),
                "PG {pg_ver} must accept SET EXPRESSION AS: {rules:?}"
            );
        }
    }

    // 3. PG 18+: ALTER TABLE ... ADD CONSTRAINT ... NOT NULL NOT VALID is accepted on PG 18,
    //    while PG 14-17 require CHECK (...) NOT VALID.
    let nn_not_valid_sql = "        CREATE TABLE sm_core.sm_mat_nn (id integer, val text);
        ALTER TABLE sm_core.sm_mat_nn ADD CONSTRAINT nn_val NOT NULL val NOT VALID;";
    for pg_ver in [140_000, 150_000, 160_000, 170_000, 180_000] {
        let rules = run_rules(pg_ver, nn_not_valid_sql);
        if pg_ver < 180_000 {
            assert!(
                rules.contains("chain-conflict"),
                "PG {pg_ver} must flag PG 18+ NOT NULL NOT VALID as unsupported: {rules:?}"
            );
        } else {
            assert!(
                !rules.contains("chain-conflict"),
                "PG {pg_ver} must accept NOT NULL NOT VALID: {rules:?}"
            );
        }
    }
}
