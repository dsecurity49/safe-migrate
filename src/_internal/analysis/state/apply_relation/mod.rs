//! Relation state-transition module root (`CREATE/ALTER/DROP TABLE`, `LOCK TABLE`, `TRUNCATE`, `VACUUM`)
//! and shared table-target validation helpers.

use super::{AnalysisState, CascadeResult, MutationResult, ObjectLookup, RelationOverlay};
use crate::_internal::analysis::evidence::{EvidenceCode, EvidenceScope};
use crate::_internal::analysis::facts::TableConstraintFact;
use crate::_internal::analysis::graph::{DependencyEdge, DependencyKind};
use crate::_internal::analysis::mutations::{
    AlterTableActionMutation, CreateTable, DropTable, PersistenceMutation, Rename,
};
use crate::_internal::analysis::mutations::{LockTableMutation, TruncateMutation};
use crate::_internal::analysis::namespace::is_session_temp_schema;
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::model::builtin_type::BuiltinTypeCatalogue;
use crate::_internal::model::constraint::{ConstraintKind, ConstraintState};
use crate::_internal::model::data_type::{ParsedDataType, WIDENED_NUMERIC_SCALE_VERSION};
use crate::_internal::model::index::{IndexDefinition, IndexPredicate, index_keys};
use crate::_internal::model::relation::{ColumnAction, RelationKind, RelationState};
use crate::_internal::model::sequence::{
    SequenceKind, SequenceOverlay, SequenceParameters, SequencePersistence, SequenceState,
};
use crate::_internal::model::trigger::{TriggerOverlay, TriggerState};
use std::collections::HashSet;

type RelationLookup = ObjectLookup;

mod alter_table;
mod create_table;
mod drop;
mod partition;
mod relation_helpers;
mod rename;

/// Match PostgreSQL's stable `pg_get_expr(relpartbound, ...)` spelling for
/// the bound forms represented by the typed Squawk node.
fn canonical_partition_bound(bound: &str) -> String {
    let trimmed = bound.trim();
    let Some(typed) = parse_typed_bound(trimmed) else {
        return trimmed.to_string();
    };
    match typed {
        TypedBound::Default => "DEFAULT".to_string(),
        TypedBound::In(datums) => {
            let values = datums
                .into_iter()
                .map(|d| d.text)
                .collect::<Vec<_>>()
                .join(", ");
            format!("FOR VALUES IN ({values})")
        }
        TypedBound::FromTo { from, to } => {
            let from_str = from
                .into_iter()
                .map(|d| d.text)
                .collect::<Vec<_>>()
                .join(", ");
            let to_str = to
                .into_iter()
                .map(|d| d.text)
                .collect::<Vec<_>>()
                .join(", ");
            format!("FOR VALUES FROM ({from_str}) TO ({to_str})")
        }
        TypedBound::With { modulus, remainder } => {
            format!("FOR VALUES WITH ({modulus}, {remainder})")
        }
    }
}

/// Whether PostgreSQL retains a CHECK constraint on `DETACH PARTITION
/// CONCURRENTLY` and whether the local model can reproduce its exact text.
#[derive(Debug)]
enum RetainedCheckSynthesis {
    /// HASH partitions never gain a retained constraint.
    NoCheck,
    /// Exact `pg_get_expr(conbin)` text of the retained CHECK.
    Definition(String),
    /// The predicate is not representable exactly; callers keep the
    /// conservative `UnsupportedSemantics` taint.
    CantResolve,
}

/// Split `input` on `separator` at the top nesting level of `()`, `[]`, `{}`
/// and single-quoted SQL string literals (with doubled-quote handling).
pub(crate) fn split_top_level(input: &str, separator: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth: i32 = 0;
    let mut chars = input.char_indices().peekable();
    while let Some((index, ch)) = chars.next() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            '\'' => {
                while let Some((_, quoted)) = chars.next() {
                    if quoted == '\'' {
                        match chars.peek() {
                            Some((_, '\'')) => {
                                chars.next();
                            }
                            _ => break,
                        }
                    }
                }
            }
            _ => {}
        }
        if ch == separator && depth <= 0 {
            parts.push(&input[start..index]);
            start = index + ch.len_utf8();
        }
    }
    parts.push(&input[start..]);
    parts
}

/// Splits a SQL literal at the first `::` cast operator outside single quotes.
fn split_sql_cast(raw: &str) -> (&str, Option<&str>) {
    let bytes = raw.as_bytes();
    let mut in_quote = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            if in_quote && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                i += 2;
                continue;
            }
            in_quote = !in_quote;
            i += 1;
            continue;
        }
        if !in_quote && bytes[i] == b':' && i + 1 < bytes.len() && bytes[i + 1] == b':' {
            return (&raw[..i], Some(&raw[i + 2..]));
        }
        i += 1;
    }
    (raw, None)
}

/// Return the SQL string value of a bound/constraint literal token, unwrapping
/// a leading `'...'` (doubled quotes) and any `::type` suffix. Bare tokens
/// (numbers, booleans, identifiers) pass through unchanged.
fn decode_sql_literal(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let raw = split_sql_cast(raw).0.trim();
    if let Some(inner) = raw.strip_prefix('\'') {
        let mut value = String::new();
        let mut chars = inner.char_indices().peekable();
        while let Some((_, ch)) = chars.next() {
            if ch == '\'' {
                match chars.peek() {
                    Some((_, '\'')) => {
                        chars.next();
                        value.push('\'');
                    }
                    _ => return Some(value),
                }
            } else {
                value.push(ch);
            }
        }
        None
    } else if !raw.chars().any(|ch| matches!(ch, '(' | ')' | '\'')) {
        Some(raw.to_string())
    } else {
        None
    }
}

/// Choose the array element type for a folded `ARRAY[...]` constant. When
/// elements carry homogeneous `::type` casts that cast is used; otherwise the
/// key column type applies. Mixed casts conservatively fail (`None`).
fn array_element_type(elements: &[&str], fallback: &str) -> Option<String> {
    let first_cast = split_sql_cast(elements.first()?)
        .1
        .map(|s| split_sql_cast(s).0.trim().to_owned());
    for element in elements.iter().skip(1) {
        let cast = split_sql_cast(element)
            .1
            .map(|s| split_sql_cast(s).0.trim().to_owned());
        if cast != first_cast {
            return None;
        }
    }
    Some(first_cast.unwrap_or_else(|| fallback.to_string()))
}

/// Render partition-list values in the array-constant element syntax for the
/// key column type (`t`/`f` for booleans, otherwise the element text as-is).
fn elements_for_array(
    values: &[String],
    column_type: &str,
    catalogue: &BuiltinTypeCatalogue,
) -> Option<Vec<String>> {
    let parsed = ParsedDataType::parse(column_type, catalogue);
    if !parsed.is_builtin() {
        return None;
    }
    if parsed.is_named("bool") {
        values
            .iter()
            .map(|value| {
                if value.eq_ignore_ascii_case("true") {
                    Some("t".to_string())
                } else if value.eq_ignore_ascii_case("false") {
                    Some("f".to_string())
                } else {
                    None
                }
            })
            .collect()
    } else if parsed.is_named("numeric") {
        let scale = parsed.numeric_scale();
        Some(
            values
                .iter()
                .map(|value| {
                    if is_plain_integer(value)
                        && let Some(scale) = scale
                    {
                        let zeros = "0".repeat(scale.zero_padding());
                        return format!("{value}.{zeros}");
                    }
                    value.clone()
                })
                .collect(),
        )
    } else if matches!(
        parsed.builtin().map(|b| b.typname.as_str()),
        Some(
            "int2"
                | "int4"
                | "int8"
                | "text"
                | "name"
                | "varchar"
                | "bpchar"
                | "date"
                | "timestamp"
        )
    ) {
        Some(values.to_vec())
    } else {
        None
    }
}

/// Serialize array element values into the `{...}` array-literal text with
/// PostgreSQL's element quoting (double quotes around elements containing
/// specials, `"` and `\` backslash-escaped) and single-quote doubling for the
/// enclosing string literal.
fn serialize_array_literal(values: &[String]) -> String {
    let inner = values
        .iter()
        .map(|value| {
            let special = value.is_empty()
                || value.contains([',', '"', '\\', '{', '}'])
                || value.contains(char::is_whitespace);
            let token = if special {
                let mut quoted = String::from("\"");
                for ch in value.chars() {
                    if ch == '"' || ch == '\\' {
                        quoted.push('\\');
                    }
                    quoted.push(ch);
                }
                quoted.push('"');
                quoted
            } else {
                value.to_string()
            };
            token.replace('\'', "''")
        })
        .collect::<Vec<_>>()
        .join(",");
    format!("{{{inner}}}")
}

/// Fold a single-datum boolean LIST predicate (`X = true` -> `X`,
/// `X = false` -> `NOT X`). Non-boolean single-datum predicates are already in
/// final form and are returned unchanged.
fn fold_boolean_equality(predicate: &str) -> Option<String> {
    let equality = predicate
        .find("= true")
        .map(|position| (position, "= true", true))
        .or_else(|| {
            predicate
                .find("= false")
                .map(|position| (position, "= false", false))
        });
    let Some((position, needle, is_true)) = equality else {
        return Some(predicate.to_string());
    };
    let open = predicate[..position].rfind('(')?;
    let variable = predicate[open + 1..position].trim();
    if variable.is_empty() || !variable.chars().all(|ch| ch.is_alphanumeric() || ch == '_') {
        return None;
    }
    let after = &predicate[position + needle.len()..];
    let close = after.find(')')?;
    let replacement = if is_true {
        variable.to_string()
    } else {
        format!("(NOT {variable})")
    };
    Some(format!(
        "{}{}{}",
        &predicate[..open],
        replacement,
        &after[close + 1..]
    ))
}

/// Extract the column variable referenced by an `= ANY (...)`/`= true` clause
/// from a fully-deparsed predicate (`((col IS NOT NULL) AND (col = ...))` or
/// `((col IS NULL) OR (col = ANY (...)))`).
fn predicate_column_name(predicate: &str) -> Option<String> {
    let start = predicate
        .find(" IS NOT NULL)")
        .or_else(|| predicate.find(" IS NULL)"))?;
    let open = predicate[..start].rfind('(')?;
    let name = predicate[open + 1..start].trim();
    if name.is_empty() || !name.chars().all(|ch| ch.is_alphanumeric() || ch == '_') {
        None
    } else {
        Some(name.to_string())
    }
}

/// Deparse a single bound literal exactly as `get_const_expr`/`ruleutils`
/// would for the column's data type: booleans bare, INT4 bare when
/// non-negative and quoted otherwise, smallint/bigint/real/double always
/// quoted, numeric quoted unless it looks like a float literal, and
/// text-like/uuid/ISO-date values quoted with a `::type` cast.
fn deparse_partition_literal_inner(
    data_type: &str,
    raw: &str,
    catalogue: &BuiltinTypeCatalogue,
    allow_timestamptz: bool,
) -> Option<String> {
    let decoded = decode_sql_literal(raw)?;
    let parsed = ParsedDataType::parse(data_type, catalogue);
    if !parsed.is_builtin() {
        return None;
    }
    let typname = parsed
        .builtin()
        .map(|b| b.typname.as_str())
        .unwrap_or_default();
    if typname == "bool" {
        if decoded.eq_ignore_ascii_case("true") {
            Some("true".to_string())
        } else if decoded.eq_ignore_ascii_case("false") {
            Some("false".to_string())
        } else {
            None
        }
    } else if typname == "int4" {
        let value: i64 = decoded.parse().ok()?;
        if (i32::MIN as i64..=i32::MAX as i64).contains(&value) {
            Some(if value >= 0 {
                value.to_string()
            } else {
                format!("'{value}'::integer")
            })
        } else {
            None
        }
    } else if typname == "int2" {
        let value: i16 = decoded.parse().ok()?;
        Some(format!("'{value}'::smallint"))
    } else if typname == "int8" {
        let value: i64 = decoded.parse().ok()?;
        Some(format!("'{value}'::bigint"))
    } else if typname == "numeric" {
        // When the column type carries a typmod (e.g. numeric(10,2)), PostgreSQL's
        // get_const_expr casts and applies the column scale: an integer input `5`
        // is rendered as `5.00::numeric(10,2)` when scale=2.  Bare `numeric` with
        // a float-like constant is printed without a cast.
        if parsed.has_typmod() {
            let scale = parsed.numeric_scale().map_or(0, |s| s.zero_padding());
            let scaled = if is_plain_integer(&decoded) && scale > 0 {
                format!("{decoded}.{}", "0".repeat(scale))
            } else {
                decoded
            };
            Some(format!("{scaled}::{data_type}"))
        } else if numeric_float_like(&decoded) {
            Some(decoded)
        } else {
            Some(format!("'{decoded}'::numeric"))
        }
    } else if typname == "float4" || typname == "float8" {
        numeric_float_like(&decoded).then(|| format!("'{decoded}'::{data_type}"))
    } else if typname == "date" {
        is_iso_date(&decoded).then(|| format!("'{decoded}'::date"))
    } else if typname == "uuid" {
        is_uuid(&decoded).then(|| format!("'{decoded}'::uuid"))
    } else if matches!(
        typname,
        "text" | "name" | "varchar" | "bpchar" | "timestamp"
    ) || (allow_timestamptz && typname == "timestamptz")
    {
        // `timestamptz` is deliberately absent when `allow_timestamptz` is false:
        // catalog synthesis depends on session TimeZone, whereas partition-bound
        // CHECK implication compares normalized UTC instants.
        Some(format!("'{}'::{}", decoded.replace('\'', "''"), parsed))
    } else {
        None
    }
}

/// `YYYY-MM-DD` with digits everywhere else.
fn is_iso_date(value: &str) -> bool {
    value.len() == 10
        && value.as_bytes()[4] == b'-'
        && value.as_bytes()[7] == b'-'
        && value
            .chars()
            .enumerate()
            .all(|(index, ch)| (index == 4 || index == 7) || ch.is_ascii_digit())
}

/// Canonical 8-4-4-4-12 hexadecimal form.
fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && [8, 13, 18, 23]
            .iter()
            .all(|index| value.as_bytes()[*index] == b'-')
        && value.chars().all(|ch| ch.is_ascii_hexdigit() || ch == '-')
}
/// `get_const_expr` prints a NUMERIC constant bare when it looks like a float
/// literal (starts with a digit and contains `.`, `e`, or `E`).
fn numeric_float_like(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_digit()
        && value[first.len_utf8()..]
            .chars()
            .any(|ch| matches!(ch, '.' | 'e' | 'E'))
}

/// True when the value is a plain signed or unsigned integer literal: all ASCII
/// digits with an optional leading sign. This is the only numeric text that
/// PostgreSQL's `get_const_expr` rewrites to a scale-padded form; values in
/// exponent (`5e2`) or decimal (`5.0`) notation must pass through unchanged.
fn is_plain_integer(value: &str) -> bool {
    let digits = value
        .strip_prefix('+')
        .or_else(|| value.strip_prefix('-'))
        .unwrap_or(value);
    !digits.is_empty() && digits.chars().all(|ch| ch.is_ascii_digit())
}

enum DatumKind {
    UnboundedMin,
    UnboundedMax,
    Null,
    Const,
}

struct BoundDatum {
    kind: DatumKind,
    text: String,
}

enum TypedBound {
    Default,
    In(Vec<BoundDatum>),
    FromTo {
        from: Vec<BoundDatum>,
        to: Vec<BoundDatum>,
    },
    With {
        modulus: String,
        remainder: String,
    },
}

/// Parse a partition bound into typed datums; `None` when it cannot be modeled.
fn parse_typed_bound(bound: &str) -> Option<TypedBound> {
    use squawk_syntax::SyntaxKind;
    use squawk_syntax::ast::{AstNode, Expr, PartitionType, SourceFile, Stmt};

    // Fast-path DEFAULT matching current canonical_partition_bound case-insensitivity
    if bound.trim().eq_ignore_ascii_case("DEFAULT") {
        return Some(TypedBound::Default);
    }

    // Some callers (e.g. tests) may pass a bound without the prefix.
    let wrap = if bound.trim().to_ascii_uppercase().starts_with("FOR VALUES ") {
        format!("CREATE TABLE __key PARTITION OF __parent () {bound}")
    } else {
        format!("CREATE TABLE __key PARTITION OF __parent () FOR VALUES {bound}")
    };

    let parsed = SourceFile::parse(&wrap);
    let pt = match parsed.tree().stmts().next()? {
        Stmt::CreateTable(c) => c.partition_type()?,
        _ => return None,
    };

    let parse_datum = |expr: Expr| -> Option<BoundDatum> {
        // Detect MINVALUE/MAXVALUE keyword token presence.
        if let Some(tok) = expr.syntax().first_token() {
            if tok.kind() == SyntaxKind::MINVALUE_KW {
                return Some(BoundDatum {
                    kind: DatumKind::UnboundedMin,
                    text: expr.syntax().text().to_string(),
                });
            }
            if tok.kind() == SyntaxKind::MAXVALUE_KW {
                return Some(BoundDatum {
                    kind: DatumKind::UnboundedMax,
                    text: expr.syntax().text().to_string(),
                });
            }
            if tok.kind() == SyntaxKind::NULL_KW {
                return Some(BoundDatum {
                    kind: DatumKind::Null,
                    text: expr.syntax().text().to_string(),
                });
            }
        }
        match expr {
            Expr::Literal(_) => Some(BoundDatum {
                kind: DatumKind::Const,
                text: expr.syntax().text().to_string(),
            }),
            Expr::PrefixExpr(pre) => {
                let inner = pre.expr()?;
                if matches!(inner, Expr::Literal(_))
                    && pre
                        .syntax()
                        .first_token()
                        .is_some_and(|t| t.kind() == SyntaxKind::MINUS)
                {
                    Some(BoundDatum {
                        kind: DatumKind::Const,
                        text: pre.syntax().text().to_string(),
                    })
                } else {
                    None
                }
            }
            Expr::CastExpr(cast) => {
                let inner = cast.expr()?;
                if matches!(inner, Expr::Literal(_) | Expr::PrefixExpr(_)) {
                    Some(BoundDatum {
                        kind: DatumKind::Const,
                        text: cast.syntax().text().to_string(),
                    })
                } else {
                    None
                }
            }
            _ => None,
        }
    };

    match pt {
        PartitionType::PartitionForValuesFrom(f) => {
            let from_node = f
                .syntax()
                .children()
                .find_map(squawk_syntax::ast::PartitionFromValues::cast)?;
            let to_node = f
                .syntax()
                .children()
                .find_map(squawk_syntax::ast::PartitionToValues::cast)?;
            let mut from_datums = Vec::new();
            for expr in from_node.exprs() {
                from_datums.push(parse_datum(expr)?);
            }
            let mut to_datums = Vec::new();
            for expr in to_node.exprs() {
                to_datums.push(parse_datum(expr)?);
            }
            Some(TypedBound::FromTo {
                from: from_datums,
                to: to_datums,
            })
        }
        PartitionType::PartitionForValuesIn(l) => {
            let mut datums = Vec::new();
            for expr in l.exprs() {
                datums.push(parse_datum(expr)?);
            }
            Some(TypedBound::In(datums))
        }
        PartitionType::PartitionForValuesWith(w) => {
            let mut mod_text = None;
            let mut rem_text = None;
            for bound in w.bounds() {
                if let (Some(ident), Some(literal)) = (bound.ident_token(), bound.literal()) {
                    let text = format!(
                        "{} {}",
                        ident.text().to_ascii_lowercase(),
                        literal.syntax().text()
                    );
                    match ident.text().to_ascii_uppercase().as_str() {
                        "MODULUS" => mod_text = Some(text),
                        "REMAINDER" => rem_text = Some(text),
                        _ => {}
                    }
                }
            }
            Some(TypedBound::With {
                modulus: mod_text?,
                remainder: rem_text?,
            })
        }
        PartitionType::PartitionDefault(_) => Some(TypedBound::Default),
    }
}

fn classify_partition_key_numeric(ty: &str) -> Option<bool> {
    let without_mod = ty.split('(').next().unwrap_or(ty).trim();
    let (schema_opt, name_part) = match without_mod.rsplit_once('.') {
        Some((s, n)) => (Some(s.trim().trim_matches('"')), n.trim().trim_matches('"')),
        None => (None, without_mod.trim_matches('"')),
    };
    if let Some(schema) = schema_opt
        && !schema.eq_ignore_ascii_case("pg_catalog")
    {
        return None;
    }
    let base = name_part.to_ascii_lowercase();
    match base.as_str() {
        "smallint" | "int2" | "integer" | "int" | "int4" | "bigint" | "int8" | "numeric"
        | "decimal" | "real" | "float4" | "double precision" | "float8" => Some(true),
        "text"
        | "varchar"
        | "character varying"
        | "char"
        | "character"
        | "bpchar"
        | "name"
        | "bytea"
        | "uuid"
        | "date"
        | "time"
        | "timetz"
        | "time without time zone"
        | "time with time zone"
        | "timestamp"
        | "timestamptz"
        | "timestamp without time zone"
        | "timestamp with time zone"
        | "bool"
        | "boolean"
        | "inet"
        | "cidr"
        | "macaddr"
        | "macaddr8"
        | "bit"
        | "varbit"
        | "bit varying" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
fn compare_bound_datum(a: &BoundDatum, b: &BoundDatum) -> Option<std::cmp::Ordering> {
    compare_bound_datum_typed(a, b, None, false)
}

fn parse_uuid_bound(raw: &str) -> Option<u128> {
    let trimmed = raw.trim();
    let trimmed = match (trimmed.starts_with('{'), trimmed.ends_with('}')) {
        (true, true) => &trimmed[1..trimmed.len() - 1],
        (false, false) => trimmed,
        _ => return None,
    };
    let mut hex = String::with_capacity(32);
    for ch in trimmed.chars() {
        if ch == '-' {
            continue;
        }
        if !ch.is_ascii_hexdigit() {
            return None;
        }
        hex.push(ch);
    }
    if hex.len() != 32 {
        return None;
    }
    u128::from_str_radix(&hex, 16).ok()
}

fn parse_inet_bound(raw: &str) -> Option<(u8, u128, u8, u128)> {
    let trimmed = raw.trim();
    let (addr_str, prefix_opt) = match trimmed.split_once('/') {
        Some((a, p)) => (a.trim(), Some(p.trim().parse::<u8>().ok()?)),
        None => (trimmed, None),
    };
    let ip: std::net::IpAddr = addr_str.parse().ok()?;
    match ip {
        std::net::IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let prefix = prefix_opt.unwrap_or(32);
            if prefix > 32 {
                return None;
            }
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            Some((0, u128::from(bits & mask), prefix, u128::from(bits)))
        }
        std::net::IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let prefix = prefix_opt.unwrap_or(128);
            if prefix > 128 {
                return None;
            }
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            Some((1, bits & mask, prefix, bits))
        }
    }
}

fn days_from_civil(year: i64, month: u8, day: u8) -> Option<i64> {
    // PostgreSQL's date range is 4713 BC .. 5874897 AD; bounding year also prevents i64 overflow.
    if !(-4713..=5_874_897).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
    {
        return None;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day > max_day {
        return None;
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe as i64 - 719_468)
}

fn parse_iso_date_bound(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: u8 = parts.next()?.parse().ok()?;
    let day: u8 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    days_from_civil(year, month, day)
}

fn parse_time_micros(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    let (hms, frac) = match trimmed.split_once('.') {
        Some((l, r)) => (l, Some(r)),
        None => (trimmed, None),
    };
    let mut parts = hms.split(':');
    let h: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let s: i64 = match parts.next() {
        Some(sec) => sec.parse().ok()?,
        None => 0,
    };
    if parts.next().is_some()
        || !(0..=24).contains(&h)
        || !(0..=59).contains(&m)
        || !(0..=59).contains(&s)
    {
        return None;
    }
    if h == 24 && (m != 0 || s != 0) {
        return None;
    }
    let micros: i64 = match frac {
        None => 0,
        Some(f) if !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()) => {
            let bytes = f.as_bytes();
            let mut val: i64 = 0;
            for i in 0..6 {
                val = val * 10 + i64::from(bytes.get(i).map_or(0, |b| b - b'0'));
            }
            // PostgreSQL rounds fractional seconds beyond microseconds half-up.
            if bytes.get(6).is_some_and(|&b| b >= b'5') {
                val += 1;
            }
            val
        }
        Some(_) => return None,
    };
    let total = ((h * 3600 + m * 60 + s) * 1_000_000) + micros;
    if total > 24 * 3600 * 1_000_000 {
        return None;
    }
    Some(total)
}

/// Splits a leading `YYYY-MM-DD` date prefix when followed directly by a timezone
/// suffix such as `+00`, `-05:00`, `Z`, or `UTC` (accepted by PostgreSQL `timestamptz_in`).
fn split_date_and_attached_tz(trimmed: &str) -> Option<(&str, &str)> {
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let year_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == year_start || i >= bytes.len() || bytes[i] != b'-' {
        return None;
    }
    i += 1;
    let month_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == month_start || i >= bytes.len() || bytes[i] != b'-' {
        return None;
    }
    i += 1;
    let day_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == day_start || i >= bytes.len() {
        return None;
    }
    let rest = trimmed[i..].trim();
    if rest.starts_with(['+', '-', 'Z', 'z']) || rest.eq_ignore_ascii_case("utc") {
        Some((&trimmed[..i], rest))
    } else {
        None
    }
}

/// Parses an ISO timestamp literal into `(micros_since_epoch, has_explicit_tz)`.
fn parse_iso_timestamp_bound(raw: &str) -> Option<(i128, bool)> {
    let trimmed = raw.trim();
    let sep = trimmed.find(['T', 't', ' ']);
    let (date_str, rest) = match sep {
        Some(idx) => (&trimmed[..idx], trimmed[idx + 1..].trim()),
        None => split_date_and_attached_tz(trimmed).unwrap_or((trimmed, "")),
    };
    let days = parse_iso_date_bound(date_str)?;
    if rest.is_empty() {
        return Some((i128::from(days) * 86_400_000_000, false));
    }
    let (time_str, tz_offset_secs, has_tz) = if let Some(t) = rest.strip_suffix(['Z', 'z']) {
        (t, 0i64, true)
    } else if rest.len() >= 3 && rest.as_bytes()[rest.len() - 3..].eq_ignore_ascii_case(b"utc") {
        (rest[..rest.len() - 3].trim_end(), 0i64, true)
    } else if let Some(pos) = rest.rfind(['+', '-']) {
        let sign = if rest.as_bytes()[pos] == b'+' {
            1i64
        } else {
            -1i64
        };
        let tz_part = &rest[pos + 1..];
        let (tz_h, tz_m, tz_s): (i64, i64, i64) =
            if tz_part.len() == 4 && tz_part.bytes().all(|b| b.is_ascii_digit()) {
                (tz_part[..2].parse().ok()?, tz_part[2..].parse().ok()?, 0)
            } else {
                let mut tz_chunks = tz_part.split(':');
                let h = tz_chunks.next()?.parse().ok()?;
                let m = match tz_chunks.next() {
                    Some(m) => m.parse().ok()?,
                    None => 0,
                };
                let s = match tz_chunks.next() {
                    Some(s) => s.parse().ok()?,
                    None => 0,
                };
                if tz_chunks.next().is_some() {
                    return None;
                }
                (h, m, s)
            };
        if !(0..=15).contains(&tz_h) || !(0..=59).contains(&tz_m) || !(0..=59).contains(&tz_s) {
            return None;
        }
        (&rest[..pos], sign * (tz_h * 3600 + tz_m * 60 + tz_s), true)
    } else {
        (rest, 0i64, false)
    };
    let time_us = if has_tz && time_str.trim().is_empty() {
        0
    } else {
        parse_time_micros(time_str)?
    };
    let total_us = i128::from(days) * 86_400_000_000 + i128::from(time_us)
        - i128::from(tz_offset_secs) * 1_000_000;
    Some((total_us, has_tz))
}

/// PostgreSQL bounds timezone displacements strictly below 16 hours (`MAX_TZDISP_HOUR = 15`),
/// so mixed tz/no-tz `timestamptz` literals separated by more than 16 hours have a timezone-invariant order.
const MAX_PG_TZ_DISPLACEMENT_US: u128 = 16 * 3600 * 1_000_000;

fn compare_non_numeric_bound_values(
    key_type: Option<&str>,
    sa: &str,
    sb: &str,
    timezone_is_utc: bool,
) -> Option<std::cmp::Ordering> {
    let norm = key_type
        .map(|raw| {
            let lower = raw.trim().to_ascii_lowercase();
            let stripped = lower.strip_prefix("pg_catalog.").unwrap_or(&lower);
            stripped
                .split('(')
                .next()
                .unwrap_or(stripped)
                .trim()
                .to_string()
        })
        .unwrap_or_default();
    match norm.as_str() {
        "uuid" => Some(parse_uuid_bound(sa)?.cmp(&parse_uuid_bound(sb)?)),
        "inet" | "cidr" => Some(parse_inet_bound(sa)?.cmp(&parse_inet_bound(sb)?)),
        "date" => Some(parse_iso_date_bound(sa)?.cmp(&parse_iso_date_bound(sb)?)),
        "timestamp" | "timestamp without time zone" => {
            let (ta, has_tz_a) = parse_iso_timestamp_bound(sa)?;
            let (tb, has_tz_b) = parse_iso_timestamp_bound(sb)?;
            if has_tz_a || has_tz_b {
                return None;
            }
            Some(ta.cmp(&tb))
        }
        "timestamptz" | "timestamp with time zone" => {
            let (ta, has_tz_a) = parse_iso_timestamp_bound(sa)?;
            let (tb, has_tz_b) = parse_iso_timestamp_bound(sb)?;
            if has_tz_a != has_tz_b
                && !timezone_is_utc
                && ta.abs_diff(tb) <= MAX_PG_TZ_DISPLACEMENT_US
            {
                return None;
            }
            Some(ta.cmp(&tb))
        }
        "time" | "time without time zone" => {
            Some(parse_time_micros(sa)?.cmp(&parse_time_micros(sb)?))
        }
        "timetz" | "time with time zone" => None,
        _ => Some(sa.cmp(sb)),
    }
}

fn compare_bound_datum_typed(
    a: &BoundDatum,
    b: &BoundDatum,
    key_type: Option<&str>,
    timezone_is_utc: bool,
) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering;
    match (&a.kind, &b.kind) {
        (DatumKind::UnboundedMin, DatumKind::UnboundedMin) => Some(Ordering::Equal),
        (DatumKind::UnboundedMin, _) => Some(Ordering::Less),
        (_, DatumKind::UnboundedMin) => Some(Ordering::Greater),
        (DatumKind::UnboundedMax, DatumKind::UnboundedMax) => Some(Ordering::Equal),
        (DatumKind::UnboundedMax, _) => Some(Ordering::Greater),
        (_, DatumKind::UnboundedMax) => Some(Ordering::Less),
        (DatumKind::Null, DatumKind::Null) => Some(Ordering::Equal),
        (DatumKind::Null, _) | (_, DatumKind::Null) => None,
        (DatumKind::Const, DatumKind::Const) => {
            enum DecodedBound {
                Int(i128),
                Text(String),
            }
            enum DecodedExpr {
                Int(i128),
                Float(f64),
                Numeric(String),
                Text(String),
            }
            fn decode_expr(expr: &squawk_syntax::ast::Expr) -> Option<DecodedExpr> {
                use squawk_syntax::ast::AstNode;
                match expr {
                    squawk_syntax::ast::Expr::Literal(lit) => {
                        if let Some(v) = lit.integer_value_u64() {
                            return Some(DecodedExpr::Int(i128::from(v)));
                        }
                        if lit.is_string()
                            && let Some(text) = lit.string_value()
                        {
                            return Some(DecodedExpr::Text(text));
                        }
                        let text = lit.syntax().text().to_string();
                        let trimmed = text.trim();
                        if trimmed.parse::<f64>().is_ok() {
                            return Some(DecodedExpr::Numeric(trimmed.to_string()));
                        }
                        None
                    }
                    squawk_syntax::ast::Expr::PrefixExpr(pe) => {
                        let inner = pe.expr()?.unparen();
                        let squawk_syntax::ast::Expr::Literal(lit) = inner else {
                            return None;
                        };
                        if let Some(v) = lit.integer_value_u64() {
                            return match pe.op() {
                                Some(squawk_syntax::ast::PrefixOp::Minus(_)) => {
                                    Some(DecodedExpr::Int(-i128::from(v)))
                                }
                                Some(squawk_syntax::ast::PrefixOp::Plus(_)) => {
                                    Some(DecodedExpr::Int(i128::from(v)))
                                }
                                _ => None,
                            };
                        }
                        let raw_num = lit.syntax().text().to_string();
                        let trimmed = raw_num.trim();
                        if trimmed.parse::<f64>().is_ok() {
                            return match pe.op() {
                                Some(squawk_syntax::ast::PrefixOp::Minus(_)) => {
                                    Some(DecodedExpr::Numeric(format!("-{trimmed}")))
                                }
                                Some(squawk_syntax::ast::PrefixOp::Plus(_)) => {
                                    Some(DecodedExpr::Numeric(trimmed.to_string()))
                                }
                                _ => None,
                            };
                        }
                        None
                    }
                    squawk_syntax::ast::Expr::CastExpr(cast) => {
                        let inner = cast.expr()?.unparen();
                        let target_raw = cast.ty()?.syntax().text().to_string();
                        let target = target_raw
                            .trim()
                            .to_ascii_lowercase()
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ");
                        let target = target.strip_prefix("pg_catalog.").unwrap_or(&target);
                        let base = decode_expr(&inner)?;
                        match target {
                            "int" | "int2" | "int4" | "int8" | "integer" | "smallint"
                            | "bigint" => match base {
                                DecodedExpr::Int(v) => Some(DecodedExpr::Int(v)),
                                // PG float->int uses rint() (IEEE-754 round-half-to-even).
                                DecodedExpr::Float(f) if f.is_finite() => {
                                    let r = f.round_ties_even();
                                    (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0)
                                        .contains(&r)
                                        .then_some(DecodedExpr::Int(r as i128))
                                }
                                // PG numeric->int uses exact decimal round-half-away-from-zero.
                                DecodedExpr::Numeric(s) => {
                                    round_decimal_str_to_i64(&s).map(DecodedExpr::Int)
                                }
                                // PG rejects fractional text literals like '2.5'::int.
                                DecodedExpr::Text(s) => {
                                    s.trim().parse::<i128>().ok().map(DecodedExpr::Int)
                                }
                                _ => None,
                            },
                            "float4" | "float8" | "real" | "double precision" => match base {
                                DecodedExpr::Int(v) => Some(DecodedExpr::Float(v as f64)),
                                DecodedExpr::Float(f) => Some(DecodedExpr::Float(f)),
                                DecodedExpr::Numeric(s) | DecodedExpr::Text(s) => s
                                    .trim()
                                    .parse::<f64>()
                                    .ok()
                                    .filter(|f| f.is_finite())
                                    .map(DecodedExpr::Float),
                            },
                            "numeric" | "decimal" => match base {
                                DecodedExpr::Int(v) => Some(DecodedExpr::Int(v)),
                                DecodedExpr::Float(f) if f.is_finite() => {
                                    Some(DecodedExpr::Numeric(f.to_string()))
                                }
                                DecodedExpr::Numeric(s) | DecodedExpr::Text(s) => {
                                    let t = s.trim();
                                    if t.parse::<f64>().is_ok() {
                                        Some(DecodedExpr::Numeric(t.to_string()))
                                    } else {
                                        None
                                    }
                                }
                                _ => None,
                            },
                            "text"
                            | "varchar"
                            | "character varying"
                            | "date"
                            | "timestamp"
                            | "timestamp without time zone"
                            | "timestamptz"
                            | "timestamp with time zone"
                            | "time"
                            | "time without time zone"
                            | "timetz"
                            | "time with time zone"
                            | "uuid"
                            | "inet"
                            | "cidr" => match base {
                                DecodedExpr::Text(s) => Some(DecodedExpr::Text(s)),
                                DecodedExpr::Int(_)
                                | DecodedExpr::Float(_)
                                | DecodedExpr::Numeric(_) => None,
                            },
                            _ => None,
                        }
                    }
                    _ => None,
                }
            }
            fn decode_bound(raw: &str) -> Option<DecodedBound> {
                let parsed = squawk_syntax::SourceFile::parse(&format!("SELECT {raw}"));
                let top_expr = parsed
                    .errors()
                    .is_empty()
                    .then(|| {
                        let mut stmts = parsed.tree().stmts();
                        let squawk_syntax::ast::Stmt::Select(sel) = stmts.next()? else {
                            return None;
                        };
                        if stmts.next().is_some() {
                            return None;
                        }
                        let mut targets = sel.select_clause()?.target_list()?.targets();
                        let expr = targets.next()?.expr()?.unparen();
                        if targets.next().is_some() {
                            return None;
                        }
                        Some(expr)
                    })
                    .flatten()?;
                match decode_expr(&top_expr)? {
                    DecodedExpr::Int(v) => Some(DecodedBound::Int(v)),
                    DecodedExpr::Float(f) => Some(DecodedBound::Text(f.to_string())),
                    DecodedExpr::Numeric(s) | DecodedExpr::Text(s) => Some(DecodedBound::Text(s)),
                }
            }
            let numeric_key = key_type.and_then(classify_partition_key_numeric);
            match (decode_bound(&a.text)?, decode_bound(&b.text)?) {
                (DecodedBound::Int(na), DecodedBound::Int(nb)) => Some(na.cmp(&nb)),
                (DecodedBound::Text(sa), DecodedBound::Text(sb)) => match numeric_key {
                    Some(true) => {
                        if let (Ok(na), Ok(nb)) = (sa.parse::<i128>(), sb.parse::<i128>()) {
                            Some(na.cmp(&nb))
                        } else if let (Ok(fa), Ok(fb)) = (sa.parse::<f64>(), sb.parse::<f64>()) {
                            fa.partial_cmp(&fb)
                        } else {
                            None
                        }
                    }
                    Some(false) => {
                        compare_non_numeric_bound_values(key_type, &sa, &sb, timezone_is_utc)
                    }
                    None => {
                        let lex_ord = sa.cmp(&sb);
                        let num_ord = if let (Ok(na), Ok(nb)) =
                            (sa.parse::<i128>(), sb.parse::<i128>())
                        {
                            Some(na.cmp(&nb))
                        } else if let (Ok(fa), Ok(fb)) = (sa.parse::<f64>(), sb.parse::<f64>()) {
                            fa.partial_cmp(&fb)
                        } else {
                            None
                        };
                        match num_ord {
                            Some(ord) if ord != lex_ord => None,
                            _ => Some(lex_ord),
                        }
                    }
                },
                (DecodedBound::Int(na), DecodedBound::Text(sb)) => {
                    if numeric_key == Some(false) {
                        return None;
                    }
                    if let Ok(nb) = sb.parse::<i128>() {
                        Some(na.cmp(&nb))
                    } else if let Ok(fb) = sb.parse::<f64>() {
                        (na as f64).partial_cmp(&fb)
                    } else {
                        None
                    }
                }
                (DecodedBound::Text(sa), DecodedBound::Int(nb)) => {
                    if numeric_key == Some(false) {
                        return None;
                    }
                    if let Ok(na) = sa.parse::<i128>() {
                        Some(na.cmp(&nb))
                    } else if let Ok(fa) = sa.parse::<f64>() {
                        fa.partial_cmp(&(nb as f64))
                    } else {
                        None
                    }
                }
            }
        }
    }
}

fn compare_bound_tuples(
    a: &[BoundDatum],
    b: &[BoundDatum],
    key_types: &[Option<String>],
    timezone_is_utc: bool,
) -> Option<std::cmp::Ordering> {
    if a.len() != b.len() || a.is_empty() {
        return None;
    }
    for (idx, (x, y)) in a.iter().zip(b.iter()).enumerate() {
        let key_ty = key_types.get(idx).and_then(|t| t.as_deref());
        let ord = compare_bound_datum_typed(x, y, key_ty, timezone_is_utc)?;
        if ord != std::cmp::Ordering::Equal {
            return Some(ord);
        }
    }
    Some(std::cmp::Ordering::Equal)
}

fn parse_hash_param(s: &str) -> Option<i64> {
    s.split_whitespace().last()?.parse::<i64>().ok()
}

fn gcd_i64(mut a: i64, mut b: i64) -> i64 {
    while b != 0 {
        let t = b;
        b = a % b;
        a = t;
    }
    a.abs()
}

/// Rounds a PostgreSQL decimal `numeric` literal to an `i64` using exact decimal
/// round-half-away-from-zero without passing through lossy `f64` conversion.
fn round_decimal_str_to_i64(s: &str) -> Option<i128> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    let (neg, rest) = if let Some(r) = t.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = t.strip_prefix('+') {
        (false, r)
    } else {
        (false, t)
    };
    let (mantissa, exp): (&str, i32) = match rest.find(['e', 'E']) {
        Some(idx) => {
            let exp_val = rest[idx + 1..].parse::<i32>().ok()?;
            (&rest[..idx], exp_val)
        }
        None => (rest, 0),
    };
    let (int_str, frac_str) = match mantissa.split_once('.') {
        Some((i, f)) => (i, f),
        None => (mantissa, ""),
    };
    if (int_str.is_empty() && frac_str.is_empty())
        || !int_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let digits: Vec<u8> = int_str
        .bytes()
        .chain(frac_str.bytes())
        .map(|b| b - b'0')
        .collect();
    let decimal_pos = i64::try_from(int_str.len()).ok()? + i64::from(exp);
    let first_nonzero = digits.iter().position(|&d| d != 0);
    let Some(fnz) = first_nonzero else {
        return Some(0);
    };
    let sig_digits = &digits[fnz..];
    let int_len = decimal_pos - i64::try_from(fnz).ok()?;
    if int_len > 20 {
        return None;
    }
    let mut mag: i128 = 0;
    let round_up = if int_len <= 0 {
        int_len == 0 && sig_digits[0] >= 5
    } else {
        let ilen = usize::try_from(int_len).ok()?;
        for i in 0..ilen {
            let d = sig_digits.get(i).copied().unwrap_or(0);
            mag = mag.checked_mul(10)?.checked_add(i128::from(d))?;
        }
        sig_digits.get(ilen).copied().unwrap_or(0) >= 5
    };
    if round_up {
        mag = mag.checked_add(1)?;
    }
    let signed = if neg { -mag } else { mag };
    i64::try_from(signed).ok()?;
    Some(signed)
}

impl AnalysisState {
    /// Classifies a column type into its PostgreSQL foreign-key equality-comparable
    /// family after canonicalizing aliases and unwrapping domains.
    pub(super) fn fk_comparable_type_family(&self, ty: &str) -> &'static str {
        let canon = crate::_internal::analysis::resolver::Resolver::normalize_function_arg_type(
            ty,
            self.builtin_types(),
        )
        .render();
        let base = self.unwrap_domain_to_base(canon);
        let short = base
            .strip_prefix("pg_catalog.")
            .unwrap_or(&base)
            .split('(')
            .next()
            .unwrap_or(&base)
            .trim();
        match short {
            "int2" | "int4" | "int8" | "smallint" | "integer" | "bigint" | "numeric"
            | "decimal" | "float4" | "float8" | "real" | "double precision" => "numeric",
            "text" | "varchar" | "bpchar" | "character varying" | "character" | "char" | "name" => {
                "string"
            }
            "bool" | "boolean" => "boolean",
            "uuid" => "uuid",
            "date"
            | "timestamp"
            | "timestamp without time zone"
            | "timestamptz"
            | "timestamp with time zone" => "datetime",
            "time" | "time without time zone" => "time",
            "timetz" | "time with time zone" => "timetz",
            "bytea" => "bytea",
            "json" => "json",
            "jsonb" => "jsonb",
            "inet" | "cidr" => "net",
            _ => "",
        }
    }

    /// Resolves declared column data types for each partition key position on `parent_id`,
    /// returning an empty vec when keys are expression-based, collated, or unknown.
    fn partition_key_types(&self, parent_id: &ObjectId) -> Vec<Option<String>> {
        let Some(RelationOverlay::Present(parent)) = self.local.relations.get(parent_id) else {
            return Vec::new();
        };
        let Some(keys) = self.partition_key_columns(parent_id) else {
            return Vec::new();
        };
        keys.iter()
            .map(|(col_name, _)| {
                parent
                    .columns
                    .iter()
                    .find(|c| c.name == *col_name)
                    .and_then(|c| c.data_type.clone())
            })
            .collect()
    }

    /// Computes the merged partition bound for `ALTER TABLE ... MERGE PARTITIONS (sources...) INTO target`.
    /// Validates RANGE contiguity (no gaps) and LIST union; rejects HASH partitioning.
    pub(super) fn compute_merged_partition_bound(
        &self,
        parent_id: &ObjectId,
        sources: &[ObjectId],
    ) -> Result<Option<String>, MutationResult> {
        let Some(RelationOverlay::Present(parent)) = self.local.relations.get(parent_id) else {
            return Ok(None);
        };
        let Some(strategy) = parent.partition_type.as_deref() else {
            return Err(MutationResult::conflict(format!(
                "partition parent '{}' is not partitioned",
                parent_id
            )));
        };
        let strategy_upper = strategy.to_ascii_uppercase();
        if strategy_upper.contains("HASH") {
            return Err(MutationResult::conflict(format!(
                "cannot merge partitions of hash-partitioned table '{}'",
                parent_id
            )));
        }

        let mut parsed_sources: Vec<(ObjectId, TypedBound)> = Vec::new();
        for src in sources {
            let Some(RelationOverlay::Present(rel)) = self.local.relations.get(src) else {
                return Ok(None);
            };
            let Some(bound_str) = rel.partition_bound.as_deref() else {
                return Ok(None);
            };
            let Some(parsed) = parse_typed_bound(bound_str) else {
                return Ok(None);
            };
            parsed_sources.push((src.clone(), parsed));
        }

        let has_default = parsed_sources
            .iter()
            .any(|(_, b)| matches!(b, TypedBound::Default));
        let non_default_sources: Vec<(ObjectId, TypedBound)> = parsed_sources
            .into_iter()
            .filter(|(_, b)| !matches!(b, TypedBound::Default))
            .collect();

        let key_types = self.partition_key_types(parent_id);
        let first_key_type = key_types.first().and_then(|t| t.as_deref());

        if strategy_upper.contains("RANGE") {
            let mut ranges: Vec<(ObjectId, Vec<BoundDatum>, Vec<BoundDatum>)> = Vec::new();
            for (src_id, bound) in non_default_sources {
                let TypedBound::FromTo { from, to } = bound else {
                    return Ok(None);
                };
                ranges.push((src_id, from, to));
            }
            // Sort by lower bound; bail out gracefully if any pair is incomparable.
            let mut comparable = true;
            for i in 0..ranges.len() {
                for j in (i + 1)..ranges.len() {
                    if compare_bound_tuples(
                        &ranges[i].1,
                        &ranges[j].1,
                        &key_types,
                        self.effective_timezone_is_utc(),
                    )
                    .is_none()
                    {
                        comparable = false;
                        break;
                    }
                }
            }
            if !comparable || ranges.is_empty() {
                return Ok(None);
            }
            ranges.sort_by(|a, b| {
                compare_bound_tuples(&a.1, &b.1, &key_types, self.effective_timezone_is_utc())
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            for window in ranges.windows(2) {
                let (_, _, prev_to) = &window[0];
                let (next_id, next_from, _) = &window[1];
                match compare_bound_tuples(
                    prev_to,
                    next_from,
                    &key_types,
                    self.effective_timezone_is_utc(),
                ) {
                    Some(std::cmp::Ordering::Equal) => {}
                    Some(_) => {
                        return Err(MutationResult::conflict(format!(
                            "lower bound of partition '{}' does not match upper bound of previous partition",
                            next_id
                        )));
                    }
                    None => return Ok(None),
                }
            }
            if has_default {
                return Ok(Some("DEFAULT".to_string()));
            }
            let min_from = ranges
                .first()
                .map(|(_, f, _)| {
                    f.iter()
                        .map(|d| d.text.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            let max_to = ranges
                .last()
                .map(|(_, _, t)| {
                    t.iter()
                        .map(|d| d.text.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            return Ok(Some(canonical_partition_bound(&format!(
                "FOR VALUES FROM ({min_from}) TO ({max_to})"
            ))));
        }

        if strategy_upper.contains("LIST") {
            let mut all_vals: Vec<BoundDatum> = Vec::new();
            for (_, bound) in non_default_sources {
                let TypedBound::In(vals) = bound else {
                    return Ok(None);
                };
                for v in vals {
                    if !all_vals.iter().any(|existing| {
                        compare_bound_datum_typed(
                            existing,
                            &v,
                            first_key_type,
                            self.effective_timezone_is_utc(),
                        ) == Some(std::cmp::Ordering::Equal)
                    }) {
                        all_vals.push(v);
                    }
                }
            }
            if has_default {
                return Ok(Some("DEFAULT".to_string()));
            }
            let joined = all_vals
                .iter()
                .map(|d| d.text.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            return Ok(Some(canonical_partition_bound(&format!(
                "FOR VALUES IN ({joined})"
            ))));
        }

        Ok(None)
    }

    /// Validates target partition bounds for `ALTER TABLE ... SPLIT PARTITION source INTO (targets...)`.
    /// Checks strategy match, non-empty RANGE bounds, pairwise non-overlap, sibling non-overlap,
    /// and containment within `source`'s bound when `source` is not a DEFAULT partition.
    pub(super) fn validate_split_partition_bounds(
        &self,
        parent_id: &ObjectId,
        source_id: &ObjectId,
        targets: &[crate::_internal::analysis::mutations::SplitPartitionTargetMutation],
    ) -> Result<bool, MutationResult> {
        let Some(RelationOverlay::Present(parent)) = self.local.relations.get(parent_id) else {
            return Ok(false);
        };
        let Some(strategy) = parent.partition_type.as_deref() else {
            return Err(MutationResult::conflict(format!(
                "partition parent '{}' is not partitioned",
                parent_id
            )));
        };
        let strategy_upper = strategy.to_ascii_uppercase();
        if strategy_upper.contains("HASH") {
            return Err(MutationResult::conflict(format!(
                "cannot split partition of hash-partitioned table '{}'",
                parent_id
            )));
        }

        let source_bound = match self.local.relations.get(source_id) {
            Some(RelationOverlay::Present(rel)) => {
                rel.partition_bound.as_deref().and_then(parse_typed_bound)
            }
            _ => None,
        };

        let key_types = self.partition_key_types(parent_id);
        let first_key_type = key_types.first().and_then(|t| t.as_deref());
        let mut all_modeled = source_bound.is_some();
        let mut parsed_targets: Vec<(ObjectId, TypedBound)> = Vec::new();
        let mut default_count = 0usize;
        for t in targets {
            let Some(parsed) = parse_typed_bound(&t.bound) else {
                all_modeled = false;
                continue;
            };
            match (&parsed, strategy_upper.as_str()) {
                (TypedBound::Default, _) => {
                    default_count += 1;
                    if default_count > 1 {
                        return Err(MutationResult::conflict(format!(
                            "partition '{}' conflicts with another default partition in SPLIT PARTITION",
                            t.id
                        )));
                    }
                    let existing_other_default = self
                        .default_partitions_of(parent_id)
                        .into_iter()
                        .find(|d| d != source_id);
                    if let Some(existing) = existing_other_default {
                        return Err(MutationResult::conflict(format!(
                            "partition '{}' conflicts with existing default partition '{}'",
                            t.id, existing
                        )));
                    }
                }
                (TypedBound::FromTo { from, to }, s) if s.contains("RANGE") => {
                    if let Some(ord) =
                        compare_bound_tuples(from, to, &key_types, self.effective_timezone_is_utc())
                        && ord != std::cmp::Ordering::Less
                    {
                        return Err(MutationResult::conflict(format!(
                            "empty range bound specified for partition '{}'",
                            t.id
                        )));
                    }
                }
                (TypedBound::In(_), s) if s.contains("LIST") => {}
                _ => {
                    return Err(MutationResult::conflict(format!(
                        "invalid bound specification '{}' for {} partitioned table '{}'",
                        t.bound, strategy_upper, parent_id
                    )));
                }
            }
            // Containment check against non-DEFAULT source partition
            if let Some(ref src_b) = source_bound {
                match (src_b, &parsed) {
                    (TypedBound::Default, _) => {}
                    (_, TypedBound::Default) => {
                        return Err(MutationResult::conflict(format!(
                            "cannot create DEFAULT partition '{}' when splitting non-default partition '{}'",
                            t.id, source_id
                        )));
                    }
                    (
                        TypedBound::FromTo {
                            from: src_from,
                            to: src_to,
                        },
                        TypedBound::FromTo { from: tf, to: tt },
                    ) => {
                        if tf.len() != src_from.len() || tt.len() != src_to.len() {
                            return Err(MutationResult::conflict(format!(
                                "partition bound of '{}' has mismatched column count for split partition '{}'",
                                t.id, source_id
                            )));
                        }
                        match (
                            compare_bound_tuples(
                                tf,
                                src_from,
                                &key_types,
                                self.effective_timezone_is_utc(),
                            ),
                            compare_bound_tuples(
                                tt,
                                src_to,
                                &key_types,
                                self.effective_timezone_is_utc(),
                            ),
                        ) {
                            (Some(lo), Some(hi)) => {
                                if lo == std::cmp::Ordering::Less
                                    || hi == std::cmp::Ordering::Greater
                                {
                                    return Err(MutationResult::conflict(format!(
                                        "partition bound of '{}' exceeds bounds of split partition '{}'",
                                        t.id, source_id
                                    )));
                                }
                            }
                            _ => {
                                all_modeled = false;
                            }
                        }
                    }
                    (TypedBound::In(src_vals), TypedBound::In(t_vals)) => {
                        for tv in t_vals {
                            let mut matched = false;
                            let mut saw_unknown = false;
                            for sv in src_vals {
                                match compare_bound_datum_typed(
                                    sv,
                                    tv,
                                    first_key_type,
                                    self.effective_timezone_is_utc(),
                                ) {
                                    Some(std::cmp::Ordering::Equal) => {
                                        matched = true;
                                        break;
                                    }
                                    Some(_) => {}
                                    None => saw_unknown = true,
                                }
                            }
                            if !matched {
                                if saw_unknown {
                                    all_modeled = false;
                                } else {
                                    return Err(MutationResult::conflict(format!(
                                        "partition bound of '{}' contains value '{}' not in split partition '{}'",
                                        t.id, tv.text, source_id
                                    )));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            parsed_targets.push((t.id.clone(), parsed));
        }

        // Pairwise overlap among new split targets
        for i in 0..parsed_targets.len() {
            for j in (i + 1)..parsed_targets.len() {
                let (id1, b1) = &parsed_targets[i];
                let (id2, b2) = &parsed_targets[j];
                match (b1, b2) {
                    (
                        TypedBound::FromTo { from: f1, to: t1 },
                        TypedBound::FromTo { from: f2, to: t2 },
                    ) => match (
                        compare_bound_tuples(f1, t2, &key_types, self.effective_timezone_is_utc()),
                        compare_bound_tuples(f2, t1, &key_types, self.effective_timezone_is_utc()),
                    ) {
                        (Some(o1), Some(o2)) => {
                            if o1 == std::cmp::Ordering::Less && o2 == std::cmp::Ordering::Less {
                                return Err(MutationResult::conflict(format!(
                                    "partition '{}' would overlap partition '{}'",
                                    id2, id1
                                )));
                            }
                        }
                        _ => {
                            all_modeled = false;
                        }
                    },
                    (TypedBound::In(v1), TypedBound::In(v2))
                        if v1.iter().any(|a| {
                            v2.iter().any(|b| {
                                compare_bound_datum_typed(
                                    a,
                                    b,
                                    first_key_type,
                                    self.effective_timezone_is_utc(),
                                ) == Some(std::cmp::Ordering::Equal)
                            })
                        }) =>
                    {
                        return Err(MutationResult::conflict(format!(
                            "partition '{}' would overlap partition '{}'",
                            id2, id1
                        )));
                    }
                    _ => {}
                }
            }
        }

        // Overlap against existing sibling partitions (excluding source_id)
        let siblings: Vec<(ObjectId, TypedBound)> = self
            .local
            .graph
            .edges()
            .iter()
            .filter(|e| {
                self.dependency_edge_is_current(e)
                    && matches!(
                        e.kind,
                        DependencyKind::PartitionOf | DependencyKind::PartitionDetachPending
                    )
                    && e.referenced == *parent_id
                    && e.dependent != *source_id
            })
            .filter_map(|e| {
                let RelationOverlay::Present(rel) = self.local.relations.get(&e.dependent)? else {
                    return None;
                };
                let parsed = parse_typed_bound(rel.partition_bound.as_deref()?)?;
                Some((e.dependent.clone(), parsed))
            })
            .collect();

        for (tid, tb) in &parsed_targets {
            for (sib_id, sib_b) in &siblings {
                match (tb, sib_b) {
                    (
                        TypedBound::FromTo { from: f1, to: t1 },
                        TypedBound::FromTo { from: f2, to: t2 },
                    ) => match (
                        compare_bound_tuples(f1, t2, &key_types, self.effective_timezone_is_utc()),
                        compare_bound_tuples(f2, t1, &key_types, self.effective_timezone_is_utc()),
                    ) {
                        (Some(o1), Some(o2)) => {
                            if o1 == std::cmp::Ordering::Less && o2 == std::cmp::Ordering::Less {
                                return Err(MutationResult::conflict(format!(
                                    "partition '{}' would overlap partition '{}'",
                                    tid, sib_id
                                )));
                            }
                        }
                        _ => {
                            all_modeled = false;
                        }
                    },
                    (TypedBound::In(v1), TypedBound::In(v2))
                        if v1.iter().any(|a| {
                            v2.iter().any(|b| {
                                compare_bound_datum_typed(
                                    a,
                                    b,
                                    first_key_type,
                                    self.effective_timezone_is_utc(),
                                ) == Some(std::cmp::Ordering::Equal)
                            })
                        }) =>
                    {
                        return Err(MutationResult::conflict(format!(
                            "partition '{}' would overlap partition '{}'",
                            tid, sib_id
                        )));
                    }
                    _ => {}
                }
            }
        }

        // Coverage check: when no DEFAULT partition is involved (neither source, nor a new target,
        // nor an existing sibling), the new targets must cover the split partition's bound exactly.
        let has_sibling_default = siblings
            .iter()
            .any(|(_, b)| matches!(b, TypedBound::Default));
        if default_count == 0
            && !has_sibling_default
            && parsed_targets.len() == targets.len()
            && let Some(ref src_b) = source_bound
        {
            match src_b {
                TypedBound::FromTo {
                    from: src_from,
                    to: src_to,
                } => {
                    let mut ranges: Vec<(&ObjectId, &Vec<BoundDatum>, &Vec<BoundDatum>)> =
                        Vec::new();
                    for (tid, tb) in &parsed_targets {
                        if let TypedBound::FromTo { from, to } = tb {
                            ranges.push((tid, from, to));
                        }
                    }
                    if ranges.len() == parsed_targets.len() && !ranges.is_empty() {
                        let mut comparable = true;
                        for i in 0..ranges.len() {
                            for j in (i + 1)..ranges.len() {
                                if compare_bound_tuples(
                                    ranges[i].1,
                                    ranges[j].1,
                                    &key_types,
                                    self.effective_timezone_is_utc(),
                                )
                                .is_none()
                                {
                                    comparable = false;
                                    break;
                                }
                            }
                        }
                        if !comparable {
                            all_modeled = false;
                        } else {
                            ranges.sort_by(|a, b| {
                                compare_bound_tuples(
                                    a.1,
                                    b.1,
                                    &key_types,
                                    self.effective_timezone_is_utc(),
                                )
                                .unwrap_or(std::cmp::Ordering::Equal)
                            });
                            if let Some((first_id, first_from, _)) = ranges.first() {
                                match compare_bound_tuples(
                                    first_from,
                                    src_from,
                                    &key_types,
                                    self.effective_timezone_is_utc(),
                                ) {
                                    Some(std::cmp::Ordering::Equal) => {}
                                    Some(_) => {
                                        return Err(MutationResult::conflict(format!(
                                            "split partition '{}' does not cover lower bound of split partition '{}'",
                                            first_id, source_id
                                        )));
                                    }
                                    None => all_modeled = false,
                                }
                            }
                            for window in ranges.windows(2) {
                                let (_, _, prev_to) = window[0];
                                let (next_id, next_from, _) = window[1];
                                match compare_bound_tuples(
                                    prev_to,
                                    next_from,
                                    &key_types,
                                    self.effective_timezone_is_utc(),
                                ) {
                                    Some(std::cmp::Ordering::Equal) => {}
                                    Some(_) => {
                                        return Err(MutationResult::conflict(format!(
                                            "lower bound of split partition '{}' does not match upper bound of previous partition",
                                            next_id
                                        )));
                                    }
                                    None => all_modeled = false,
                                }
                            }
                            if let Some((last_id, _, last_to)) = ranges.last() {
                                match compare_bound_tuples(
                                    last_to,
                                    src_to,
                                    &key_types,
                                    self.effective_timezone_is_utc(),
                                ) {
                                    Some(std::cmp::Ordering::Equal) => {}
                                    Some(_) => {
                                        return Err(MutationResult::conflict(format!(
                                            "split partition '{}' does not cover upper bound of split partition '{}'",
                                            last_id, source_id
                                        )));
                                    }
                                    None => all_modeled = false,
                                }
                            }
                        }
                    }
                }
                TypedBound::In(src_vals) => {
                    let mut all_target_vals: Vec<&BoundDatum> = Vec::new();
                    let mut all_in = true;
                    for (_, tb) in &parsed_targets {
                        if let TypedBound::In(vals) = tb {
                            all_target_vals.extend(vals.iter());
                        } else {
                            all_in = false;
                            break;
                        }
                    }
                    if all_in {
                        for sv in src_vals {
                            let mut matched = false;
                            let mut uncertain = false;
                            for tv in &all_target_vals {
                                match compare_bound_datum_typed(
                                    sv,
                                    tv,
                                    first_key_type,
                                    self.effective_timezone_is_utc(),
                                ) {
                                    Some(std::cmp::Ordering::Equal) => {
                                        matched = true;
                                        break;
                                    }
                                    None => uncertain = true,
                                    Some(_) => {}
                                }
                            }
                            if !matched {
                                if uncertain {
                                    all_modeled = false;
                                } else {
                                    return Err(MutationResult::conflict(format!(
                                        "split partition bounds do not cover value '{}' of split partition '{}'",
                                        sv.text, source_id
                                    )));
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        Ok(all_modeled)
    }

    /// Validates a partition bound specification against the parent's partitioning strategy
    /// and existing sibling partitions (`ERR-1` .. `ERR-5`).
    /// Returns `Ok(true)` when a bound comparison could not be proven (e.g.
    /// timezone-dependent `timestamptz` literals), signaling the caller to taint.
    pub(super) fn validate_partition_bound_for_parent(
        &self,
        parent_id: &ObjectId,
        child_id: &ObjectId,
        bound_str: &str,
    ) -> Result<bool, MutationResult> {
        let Some(RelationOverlay::Present(parent)) = self.local.relations.get(parent_id) else {
            return Ok(false);
        };
        let Some(strategy) = parent.partition_type.as_deref() else {
            return Ok(false);
        };
        let strategy_upper = strategy.to_ascii_uppercase();
        let Some(parsed) = parse_typed_bound(bound_str) else {
            return Ok(false);
        };
        let mut incomparable = false;

        // ERR-2: Strategy mismatch
        match (&parsed, strategy_upper.as_str()) {
            (TypedBound::Default, "HASH") => {
                return Err(MutationResult::conflict(format!(
                    "a hash-partitioned table '{}' may not have a default partition",
                    parent_id
                )));
            }
            (TypedBound::Default, _) => {}
            (TypedBound::FromTo { .. }, s) if s.contains("RANGE") => {}
            (TypedBound::In(_), s) if s.contains("LIST") => {}
            (TypedBound::With { .. }, s) if s.contains("HASH") => {}
            _ => {
                return Err(MutationResult::conflict(format!(
                    "invalid bound specification '{}' for {} partitioned table '{}'",
                    bound_str, strategy_upper, parent_id
                )));
            }
        }

        // ERR-4: Second DEFAULT partition
        if matches!(parsed, TypedBound::Default) {
            let existing_defaults: Vec<_> = self
                .default_partitions_of(parent_id)
                .into_iter()
                .filter(|d| d != child_id)
                .collect();
            if let Some(existing) = existing_defaults.first() {
                return Err(MutationResult::conflict(format!(
                    "partition '{}' conflicts with existing default partition '{}'",
                    child_id, existing
                )));
            }
        }

        let key_types = self.partition_key_types(parent_id);
        let first_key_type = key_types.first().and_then(|t| t.as_deref());

        // ERR-3: Reversed or empty RANGE bound
        if let TypedBound::FromTo { from, to } = &parsed {
            match compare_bound_tuples(from, to, &key_types, self.effective_timezone_is_utc()) {
                Some(ord) if ord != std::cmp::Ordering::Less => {
                    return Err(MutationResult::conflict(format!(
                        "empty range bound specified for partition '{}'",
                        child_id
                    )));
                }
                None => incomparable = true,
                _ => {}
            }
        }

        // ERR-5: Invalid HASH modulus / remainder
        if let TypedBound::With { modulus, remainder } = &parsed {
            if let Some(m) = parse_hash_param(modulus)
                && m <= 0
            {
                return Err(MutationResult::conflict(
                    "modulus for hash partition must be an integer value greater than zero"
                        .to_string(),
                ));
            }
            if let (Some(m), Some(r)) = (parse_hash_param(modulus), parse_hash_param(remainder))
                && (r < 0 || r >= m)
            {
                return Err(MutationResult::conflict(
                    "remainder for hash partition must be non-negative and less than modulus"
                        .to_string(),
                ));
            }
        }

        // ERR-1: Overlap with existing sibling partitions
        let siblings: Vec<(ObjectId, String)> = self
            .local
            .graph
            .edges()
            .iter()
            .filter(|e| {
                self.dependency_edge_is_current(e)
                    && matches!(
                        e.kind,
                        DependencyKind::PartitionOf | DependencyKind::PartitionDetachPending
                    )
                    && e.referenced == *parent_id
                    && e.dependent != *child_id
            })
            .filter_map(|e| {
                let RelationOverlay::Present(rel) = self.local.relations.get(&e.dependent)? else {
                    return None;
                };
                Some((e.dependent.clone(), rel.partition_bound.clone()?))
            })
            .collect();

        for (sib_id, sib_bound_str) in siblings {
            let Some(sib_parsed) = parse_typed_bound(&sib_bound_str) else {
                continue;
            };
            match (&parsed, &sib_parsed) {
                (
                    TypedBound::FromTo { from: f1, to: t1 },
                    TypedBound::FromTo { from: f2, to: t2 },
                ) => {
                    match (
                        compare_bound_tuples(f1, t2, &key_types, self.effective_timezone_is_utc()),
                        compare_bound_tuples(f2, t1, &key_types, self.effective_timezone_is_utc()),
                    ) {
                        (Some(o1), Some(o2))
                            if o1 == std::cmp::Ordering::Less && o2 == std::cmp::Ordering::Less =>
                        {
                            return Err(MutationResult::conflict(format!(
                                "partition '{}' would overlap partition '{}'",
                                child_id, sib_id
                            )));
                        }
                        (None, _) | (_, None) => incomparable = true,
                        _ => {}
                    }
                }
                (TypedBound::In(vals1), TypedBound::In(vals2)) => {
                    let mut list_incomparable = false;
                    let mut overlaps = false;
                    for v1 in vals1 {
                        for v2 in vals2 {
                            match compare_bound_datum_typed(
                                v1,
                                v2,
                                first_key_type,
                                self.effective_timezone_is_utc(),
                            ) {
                                Some(std::cmp::Ordering::Equal) => {
                                    overlaps = true;
                                    break;
                                }
                                None => list_incomparable = true,
                                _ => {}
                            }
                        }
                        if overlaps {
                            break;
                        }
                    }
                    if overlaps {
                        return Err(MutationResult::conflict(format!(
                            "partition '{}' would overlap partition '{}'",
                            child_id, sib_id
                        )));
                    }
                    if list_incomparable {
                        incomparable = true;
                    }
                }
                (
                    TypedBound::With {
                        modulus: m1s,
                        remainder: r1s,
                    },
                    TypedBound::With {
                        modulus: m2s,
                        remainder: r2s,
                    },
                ) => {
                    if let (Some(m1), Some(r1), Some(m2), Some(r2)) = (
                        parse_hash_param(m1s),
                        parse_hash_param(r1s),
                        parse_hash_param(m2s),
                        parse_hash_param(r2s),
                    ) {
                        let g = gcd_i64(m1, m2);
                        if g > 0 && r1.rem_euclid(g) == r2.rem_euclid(g) {
                            return Err(MutationResult::conflict(format!(
                                "partition '{}' would overlap partition '{}'",
                                child_id, sib_id
                            )));
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(incomparable)
    }
}

/// The relation kinds PostgreSQL's `ATSimplePermissions` admits for each
/// `ALTER TABLE` action.  A partitioned table is tracked separately because
/// some actions accept only plain tables and some only partitioned ones.
fn alter_table_action_permits(
    action: &AlterTableActionMutation,
    kind: &RelationKind,
    partitioned: bool,
) -> bool {
    use AlterTableActionMutation as Action;
    let table = *kind == RelationKind::Table && !partitioned;
    let partitioned_table = *kind == RelationKind::Table && partitioned;
    let view = *kind == RelationKind::View;
    let matview = *kind == RelationKind::MaterializedView;
    let foreign = *kind == RelationKind::ForeignTable;
    let table_like = table || partitioned_table || foreign;
    match action {
        Action::AddColumn { .. } | Action::DropColumn { .. } | Action::SetType { .. } => table_like,
        Action::RenameColumn { .. } => table_like || view || matview,
        Action::AddCheckConstraint { .. }
        | Action::DropConstraint { .. }
        | Action::ValidateConstraint { .. }
        | Action::InheritTable { .. }
        | Action::NoInheritTable { .. }
        | Action::AlterColumnInheritance
        | Action::SetNotNull { .. }
        | Action::AddNotNullConstraint { .. }
        | Action::DropNotNull { .. }
        | Action::SetGeneratedExpression { .. }
        | Action::DropGeneratedExpression { .. }
        | Action::DisableTrigger { .. }
        | Action::EnableTrigger { .. }
        | Action::SetTriggerMode { .. } => table_like,
        Action::AddForeignKey { .. }
        | Action::AddExcludeConstraint { .. }
        | Action::AddUniqueConstraint { .. }
        | Action::AddPrimaryKeyConstraint { .. } => table || partitioned_table,
        Action::SetDefault { .. } => table || partitioned_table || view || foreign,
        Action::AddIdentity { .. }
        | Action::DropIdentity { .. }
        | Action::SetIdentityGeneration { .. } => table || partitioned_table,
        Action::SetColumnOptions { .. }
        | Action::ResetColumnOptions { .. }
        | Action::SetStorage { .. } => table || partitioned_table || matview || foreign,
        Action::SetTableOptions { .. } | Action::ResetTableOptions { .. } => {
            table || partitioned_table || view || matview
        }
        Action::SetCompression { .. }
        | Action::SetAccessMethod { .. }
        | Action::SetTablespace { .. }
        | Action::SetCluster { .. }
        | Action::SetReplicaIdentity { .. } => table || partitioned_table || matview,
        Action::SetStatistics { .. } => table || partitioned_table || matview || foreign,
        Action::SetPersistence { .. } => table || partitioned_table,
        Action::AlterConstraint { .. }
        | Action::SetRowSecurity { .. }
        | Action::SetForceRowSecurity { .. }
        | Action::SetRuleMode { .. }
        | Action::SetOfType { .. } => table || partitioned_table,
        Action::RenameConstraint { .. } => table_like,
        Action::AttachPartition { .. }
        | Action::DetachPartition { .. }
        | Action::MergePartitions { .. }
        | Action::SplitPartition { .. } => partitioned_table,
        Action::OwnerTo { .. } => table_like || view || matview,
    }
}

impl AnalysisState {
    pub(in crate::_internal::analysis::state) fn apply_lock_table(
        &mut self,
        lock: &LockTableMutation,
    ) -> MutationResult {
        for target in &lock.targets {
            if let Err(result) = self.ensure_relation_target(
                &target.id,
                |kind| matches!(kind, RelationKind::Table | RelationKind::View),
                format!("locked relation '{}' does not exist", target.id),
                format!("locked relation '{}' is not a table or view", target.id),
            ) {
                return result;
            }
        }
        // Locks are transaction-scoped runtime state.  Validating each target
        // is exact; retaining them in the schema snapshot would incorrectly
        // make a lock survive COMMIT or ROLLBACK.
        MutationResult::Applied
    }

    /// Returns all relations truncated by `truncate`, including inherited and partition
    /// descendants (unless `ONLY`) and transitive foreign-key dependents when `CASCADE`.
    pub(crate) fn truncate_affected_relations(&self, truncate: &TruncateMutation) -> Vec<ObjectId> {
        let mut affected = Vec::new();
        let mut seen = HashSet::new();
        let mut expanded_inherited = HashSet::new();
        let mut expanded_partitions = HashSet::new();
        let mut expanded_cascade = HashSet::new();
        let mut queue = std::collections::VecDeque::new();
        for target in &truncate.targets {
            let resolved = self.local.graph.resolve_rename(&target.id).clone();
            if seen.insert(resolved.clone()) {
                affected.push(resolved.clone());
            }
            // Explicit non-ONLY targets expand both traditional INHERITS and partition children.
            queue.push_back((resolved, !target.only, !target.only));
        }
        while let Some((rel, expand_inh, expand_part)) = queue.pop_front() {
            if expand_inh && expanded_inherited.insert(rel.clone()) {
                for desc in self.inherited_descendants(&rel) {
                    let resolved = self.local.graph.resolve_rename(&desc).clone();
                    if seen.insert(resolved.clone()) {
                        affected.push(resolved.clone());
                    }
                    if !expanded_inherited.contains(&resolved)
                        || !expanded_partitions.contains(&resolved)
                        || (truncate.cascade && !expanded_cascade.contains(&resolved))
                    {
                        queue.push_back((resolved, true, true));
                    }
                }
            }
            if expand_part && expanded_partitions.insert(rel.clone()) {
                for desc in self.partition_descendants(&rel) {
                    let resolved = self.local.graph.resolve_rename(&desc).clone();
                    if seen.insert(resolved.clone()) {
                        affected.push(resolved.clone());
                    }
                    if !expanded_partitions.contains(&resolved)
                        || (truncate.cascade && !expanded_cascade.contains(&resolved))
                    {
                        queue.push_back((resolved, false, true));
                    }
                }
            }
            if truncate.cascade && expanded_cascade.insert(rel.clone()) {
                for edge in self.local.graph.edges() {
                    if !self.dependency_edge_is_current(edge) {
                        continue;
                    }
                    if matches!(edge.kind, DependencyKind::ForeignKey { .. }) {
                        let referenced = self.local.graph.resolve_rename(&edge.referenced);
                        if referenced == &rel {
                            let dependent =
                                self.local.graph.resolve_rename(&edge.dependent).clone();
                            if seen.insert(dependent.clone()) {
                                affected.push(dependent.clone());
                            }
                            // PG TRUNCATE CASCADE follows FKs (which partitions inherit) but does
                            // not pull in unrelated traditional INHERITS children.
                            if !expanded_partitions.contains(&dependent)
                                || !expanded_cascade.contains(&dependent)
                            {
                                queue.push_back((dependent, false, true));
                            }
                        }
                    }
                }
            }
        }
        affected
    }

    pub(in crate::_internal::analysis::state) fn apply_truncate(
        &mut self,
        truncate: &TruncateMutation,
    ) -> MutationResult {
        for target in &truncate.targets {
            if let Err(result) = self.ensure_relation_target(
                &target.id,
                |kind| kind.is_table_like(),
                format!("truncated relation '{}' does not exist", target.id),
                format!("truncated relation '{}' is not a table", target.id),
            ) {
                return result;
            }
        }
        if !truncate.cascade {
            let mut truncated_set = HashSet::new();
            for target in &truncate.targets {
                let resolved = self.local.graph.resolve_rename(&target.id).clone();
                truncated_set.insert(resolved.clone());
                if !target.only {
                    for desc in self.inherited_descendants(&target.id) {
                        truncated_set.insert(self.local.graph.resolve_rename(&desc).clone());
                    }
                    for desc in self.partition_descendants(&target.id) {
                        truncated_set.insert(self.local.graph.resolve_rename(&desc).clone());
                    }
                }
            }
            for edge in self.local.graph.edges() {
                if !self.dependency_edge_is_current(edge) {
                    continue;
                }
                if matches!(edge.kind, DependencyKind::ForeignKey { .. }) {
                    let referenced = self.local.graph.resolve_rename(&edge.referenced);
                    let dependent = self.local.graph.resolve_rename(&edge.dependent);
                    if truncated_set.contains(referenced) && !truncated_set.contains(dependent) {
                        return MutationResult::conflict(format!(
                            "cannot truncate a table referenced in a foreign key constraint: table \"{}\" references \"{}\"",
                            dependent, referenced
                        ));
                    }
                }
            }
        }
        // Row contents are runtime data rather than schema catalog state. A
        // `RESTART IDENTITY` also resets owned sequence counters, including
        // tables reached through `CASCADE`, which this model does not expand.
        // Forget every owned runtime rather than leave a value that a later
        // bound check could treat as exact.
        if truncate.restart_identity {
            let targets = truncate
                .targets
                .iter()
                .map(|target| &target.id)
                .collect::<HashSet<_>>();
            let owned = self
                .local
                .sequences
                .iter()
                .filter_map(|(id, overlay)| match overlay {
                    crate::_internal::model::sequence::SequenceOverlay::Present(sequence)
                        if sequence.owned_by.as_ref().is_some_and(|(table, _)| {
                            truncate.cascade || targets.contains(table)
                        }) =>
                    {
                        Some(id.clone())
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            for id in owned {
                self.snapshot_sequence(&id);
                if let Some(crate::_internal::model::sequence::SequenceOverlay::Present(sequence)) =
                    self.local.sequences.get_mut(&id)
                {
                    sequence.runtime =
                        crate::_internal::model::sequence::SequenceRuntime::unknown();
                    sequence.runtime_exact = false;
                }
            }
            self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
        }
        MutationResult::Applied
    }

    pub(in crate::_internal::analysis::state) fn apply_vacuum(
        &mut self,
        table_id: &Option<ObjectId>,
        is_full: bool,
        only_database_stats: bool,
        invalid_option: Option<&str>,
    ) -> MutationResult {
        if self.in_transaction() {
            return MutationResult::conflict(
                "VACUUM cannot run inside a transaction block".to_string(),
            );
        }
        if let Some(opt) = invalid_option {
            return MutationResult::conflict(format!("unrecognized VACUUM option \"{opt}\""));
        }
        if only_database_stats && table_id.is_some() {
            return MutationResult::conflict(
                "ONLY_DATABASE_STATS cannot be specified with a list of tables".to_string(),
            );
        }
        // Defer absent-table conflicts on `VACUUM FULL` so the `vacuum-full` Tier1 rule still fires.
        if !is_full && let Some(id) = table_id {
            match self.relation_lookup(id, |_| true) {
                ObjectLookup::AuthoritativelyAbsent | ObjectLookup::Tombstone => {
                    return MutationResult::conflict(format!("relation \"{id}\" does not exist"));
                }
                _ => {}
            }
        }
        // VACUUM changes physical visibility/storage state and may refresh
        // planner statistics, neither of which is represented in the
        // normalized relation model. Keep the statement available to rules,
        // but do not claim an exact post-VACUUM catalog state.
        self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Statement);
        MutationResult::Applied
    }
}

#[cfg(test)]
mod bound_datum_tests {
    use super::*;
    use std::cmp::Ordering;

    fn const_datum(text: &str) -> BoundDatum {
        BoundDatum {
            kind: DatumKind::Const,
            text: text.to_string(),
        }
    }

    #[test]
    fn compares_cast_strings_with_double_colons_and_pg16_radix_bounds() {
        assert_eq!(
            compare_bound_datum(&const_datum("'a::b'::text"), &const_datum("'a::c'::text")),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_bound_datum(&const_datum("1_000"), &const_datum("0x3e8")),
            Some(Ordering::Equal)
        );
        assert_eq!(
            compare_bound_datum(&const_datum("-0x10"), &const_datum("-10")),
            Some(Ordering::Less)
        );
    }

    #[test]
    fn truncate_cascade_excludes_traditional_inherits_child_of_fk_cascaded_table() {
        use crate::_internal::analysis::mutations::{RelationTargetMutation, TruncateMutation};
        use crate::_internal::engine::engine::SafeMigrateEngine;
        use crate::api::Config;

        let engine = SafeMigrateEngine::new(Config::default());
        let mut state = AnalysisState::new(crate::_internal::db::cache::DbCache::new());
        let sql = "
            CREATE TABLE a (id int PRIMARY KEY);
            CREATE TABLE b (id int PRIMARY KEY, a_id int REFERENCES a(id));
            CREATE TABLE c (extra text) INHERITS (b);
        ";
        let v = engine.analyze(sql, &mut state).unwrap();
        assert!(
            !v.iter().any(|x| x.rule_id == "chain-conflict"),
            "setup failed: {v:#?}"
        );
        let affected = state.truncate_affected_relations(&TruncateMutation {
            targets: vec![RelationTargetMutation {
                id: ObjectId::new("public", "a"),
                only: false,
            }],
            cascade: true,
            restart_identity: false,
        });
        assert!(affected.contains(&ObjectId::new("public", "a")));
        assert!(affected.contains(&ObjectId::new("public", "b")));
        assert!(
            !affected.contains(&ObjectId::new("public", "c")),
            "traditional INHERITS child 'c' of FK-cascaded table 'b' must not be truncated"
        );
    }
}
