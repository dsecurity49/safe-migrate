//! Session and routine configuration (GUC) parsing and validation (`lock_timeout`, `statement_timeout`,
//! `check_function_bodies`, `DateStyle`, `IntervalStyle`, `TimeZone`, and isolation/logging levels).

/// PostgreSQL stores `lock_timeout` and `statement_timeout` as signed 32-bit
/// millisecond GUCs. Values above this limit are rejected by PostgreSQL.
pub(crate) const MAX_TIMEOUT_MS: u64 = i32::MAX as u64;

/// Tracks a session GUC setting across its baseline default, session value (`SET`),
/// and transaction-local effective value (`SET LOCAL`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ScopedSetting<T> {
    pub default: T,
    pub session: T,
    pub effective: T,
}

impl<T: Clone> ScopedSetting<T> {
    pub(crate) fn new(default: T) -> Self {
        Self {
            session: default.clone(),
            effective: default.clone(),
            default,
        }
    }

    pub(crate) fn reset_effective_to_session(&mut self) {
        self.effective = self.session.clone();
    }
}

/// Parses a PostgreSQL GUC boolean literal (`on`/`off`, `true`/`false`, `yes`/`no`, `1`/`0`,
/// and unambiguous prefixes like `t`, `tr`, `f`, `y`, `n`, `of`).
pub(crate) fn parse_guc_boolean(raw: &str) -> Option<bool> {
    let unquoted = raw
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .or_else(|| raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .unwrap_or(raw);
    let val = unquoted.to_ascii_lowercase();
    match val.as_str() {
        "1" | "on" => Some(true),
        "0" | "of" | "off" => Some(false),
        _ if !val.is_empty() && ("true".starts_with(&val) || "yes".starts_with(&val)) => Some(true),
        _ if !val.is_empty() && ("false".starts_with(&val) || "no".starts_with(&val)) => {
            Some(false)
        }
        _ => None,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GucEnumCheck {
    Valid,
    Invalid,
    ValidRequiresRuntimeTzDb,
}

/// Validates an enum-valued GUC setting attached to a function or procedure (`SET key = value`),
/// including `DateStyle` comma lists and POSIX/IANA `TimeZone` specifications.
pub(crate) fn validate_routine_enum_guc(key: &str, raw: &str) -> GucEnumCheck {
    let trimmed_raw = raw.trim();
    let raw_val = trimmed_raw
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .or_else(|| {
            trimmed_raw
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
        })
        .unwrap_or(trimmed_raw)
        .trim();
    let lower_val = raw_val.to_ascii_lowercase();
    let ok = match key {
        "default_transaction_isolation" => matches!(
            lower_val.as_str(),
            "serializable" | "repeatable read" | "read committed" | "read uncommitted"
        ),
        "client_min_messages" => matches!(
            lower_val.as_str(),
            "debug5"
                | "debug4"
                | "debug3"
                | "debug2"
                | "debug1"
                | "debug"
                | "info"
                | "log"
                | "notice"
                | "warning"
                | "error"
        ),
        "log_min_messages" => matches!(
            lower_val.as_str(),
            "debug5"
                | "debug4"
                | "debug3"
                | "debug2"
                | "debug1"
                | "debug"
                | "info"
                | "notice"
                | "warning"
                | "error"
                | "log"
                | "fatal"
                | "panic"
        ),
        "intervalstyle" => matches!(
            lower_val.as_str(),
            "postgres" | "postgres_verbose" | "sql_standard" | "iso_8601"
        ),
        "datestyle" => {
            if lower_val.trim().is_empty() {
                return GucEnumCheck::Valid;
            }
            let mut style: Option<&str> = None;
            let mut order: Option<&str> = None;
            let mut any_tok = false;
            let mut ok = true;
            for raw_item in lower_val.split(',') {
                let item = raw_item.trim();
                let tok = item.trim_matches('"').trim();
                if tok.is_empty() {
                    ok = false;
                    break;
                }
                any_tok = true;
                match tok {
                    "iso" | "sql" | "postgres" | "german" => {
                        if style.is_some_and(|prev| prev != tok) {
                            ok = false;
                            break;
                        }
                        style = Some(tok);
                    }
                    "ymd" => {
                        if order.is_some_and(|prev| prev != "ymd") {
                            ok = false;
                            break;
                        }
                        order = Some("ymd");
                    }
                    "dmy" => {
                        if order.is_some_and(|prev| prev != "dmy") {
                            ok = false;
                            break;
                        }
                        order = Some("dmy");
                    }
                    "mdy" | "us" => {
                        if order.is_some_and(|prev| prev != "mdy") {
                            ok = false;
                            break;
                        }
                        order = Some("mdy");
                    }
                    _ if tok.starts_with("euro") && "european".starts_with(tok) => {
                        if order.is_some_and(|prev| prev != "dmy") {
                            ok = false;
                            break;
                        }
                        order = Some("dmy");
                    }
                    _ if tok.starts_with("noneuro") && "noneuropean".starts_with(tok) => {
                        if order.is_some_and(|prev| prev != "mdy") {
                            ok = false;
                            break;
                        }
                        order = Some("mdy");
                    }
                    "default" => {}
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            any_tok && ok
        }
        "timezone" => {
            let is_posix_or_iso_offset = |s: &str| -> bool {
                let rest = s
                    .strip_prefix("utc")
                    .or_else(|| s.strip_prefix("gmt"))
                    .or_else(|| s.strip_prefix("etc/gmt"))
                    .or_else(|| s.strip_prefix("etc/utc"))
                    .unwrap_or(s);
                let Some(signed) = rest.strip_prefix('+').or_else(|| rest.strip_prefix('-')) else {
                    return false;
                };
                if signed.is_empty() {
                    return false;
                }
                let mut parts = signed.split(':');
                let Some(hh) = parts.next() else {
                    return false;
                };
                let Ok(h) = hh.parse::<u32>() else {
                    return false;
                };
                if h > 167 {
                    return false;
                }
                let mut extra_parts = 0usize;
                for part in parts {
                    extra_parts += 1;
                    if extra_parts > 2
                        || part.len() != 2
                        || !part.parse::<u32>().is_ok_and(|m| m < 60)
                    {
                        return false;
                    }
                }
                true
            };
            if matches!(
                lower_val.as_str(),
                "cet"
                    | "cst6cdt"
                    | "cuba"
                    | "eet"
                    | "est"
                    | "est5edt"
                    | "egypt"
                    | "eire"
                    | "etc/gmt"
                    | "etc/gmt+0"
                    | "etc/gmt-0"
                    | "etc/gmt0"
                    | "etc/greenwich"
                    | "etc/uct"
                    | "etc/universal"
                    | "etc/utc"
                    | "etc/zulu"
                    | "factory"
                    | "gb"
                    | "gb-eire"
                    | "gmt"
                    | "gmt+0"
                    | "gmt-0"
                    | "gmt0"
                    | "greenwich"
                    | "hst"
                    | "hongkong"
                    | "iceland"
                    | "iran"
                    | "israel"
                    | "jamaica"
                    | "japan"
                    | "kwajalein"
                    | "libya"
                    | "localtime"
                    | "met"
                    | "mst"
                    | "mst7mdt"
                    | "nz"
                    | "nz-chat"
                    | "navajo"
                    | "posixrules"
                    | "prc"
                    | "pst8pdt"
                    | "poland"
                    | "portugal"
                    | "roc"
                    | "rok"
                    | "singapore"
                    | "turkey"
                    | "uct"
                    | "universal"
                    | "utc"
                    | "w-su"
                    | "wet"
                    | "zulu"
            ) || is_posix_or_iso_offset(&lower_val)
                || lower_val
                    .parse::<f64>()
                    .is_ok_and(|h| (-167.0..=167.0).contains(&h))
            {
                true
            } else if !lower_val.contains(',')
                && !lower_val.starts_with('<')
                && let Some((region, city)) = lower_val.split_once('/')
            {
                if !matches!(
                    region,
                    "africa"
                        | "america"
                        | "antarctica"
                        | "arctic"
                        | "asia"
                        | "atlantic"
                        | "australia"
                        | "brazil"
                        | "canada"
                        | "chile"
                        | "etc"
                        | "europe"
                        | "indian"
                        | "mexico"
                        | "pacific"
                        | "us"
                ) || city.is_empty()
                {
                    false
                } else {
                    return GucEnumCheck::ValidRequiresRuntimeTzDb;
                }
            } else {
                fn parse_posix_tz_name(s: &str) -> Option<&str> {
                    if let Some(after) = s.strip_prefix('<') {
                        let end = after.find('>')?;
                        let inner = &after[..end];
                        if inner.is_empty()
                            || !inner
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-'))
                        {
                            return None;
                        }
                        Some(&after[end + 1..])
                    } else {
                        let len = s
                            .find(|c: char| !c.is_ascii_alphabetic())
                            .unwrap_or(s.len());
                        if len < 3 {
                            return None;
                        }
                        Some(&s[len..])
                    }
                }
                // Parses a POSIX timezone offset (`[+|-]hh[:mm[:ss]]` with hours 0..=167) and returns the remaining slice.
                fn parse_posix_tz_offset(s: &str) -> Option<&str> {
                    let rest = s
                        .strip_prefix('+')
                        .or_else(|| s.strip_prefix('-'))
                        .unwrap_or(s);
                    let h_len = rest
                        .find(|c: char| !c.is_ascii_digit())
                        .unwrap_or(rest.len());
                    if h_len == 0 {
                        return None;
                    }
                    let h = rest[..h_len].parse::<u32>().ok()?;
                    if h > 167 {
                        return None;
                    }
                    let mut cur = &rest[h_len..];
                    if let Some(after_colon) = cur.strip_prefix(':') {
                        let m_len = after_colon
                            .find(|c: char| !c.is_ascii_digit())
                            .unwrap_or(after_colon.len());
                        if m_len == 0 {
                            return None;
                        }
                        let m = after_colon[..m_len].parse::<u32>().ok()?;
                        if m >= 60 {
                            return None;
                        }
                        cur = &after_colon[m_len..];
                        if let Some(after_sec) = cur.strip_prefix(':') {
                            let s_len = after_sec
                                .find(|c: char| !c.is_ascii_digit())
                                .unwrap_or(after_sec.len());
                            if s_len == 0 {
                                return None;
                            }
                            let sec = after_sec[..s_len].parse::<u32>().ok()?;
                            if sec > 60 {
                                return None;
                            }
                            cur = &after_sec[s_len..];
                        }
                    }
                    Some(cur)
                }
                fn parse_posix_dst_rule_part(part: &str) -> bool {
                    let (date_part, time_part) = match part.split_once('/') {
                        Some((d, t)) => (d, Some(t)),
                        None => (part, None),
                    };
                    let date_ok = if let Some(m_rest) = date_part.strip_prefix('m') {
                        let mut segs = m_rest.split('.');
                        let m_ok = segs
                            .next()
                            .and_then(|s| s.parse::<u32>().ok())
                            .is_some_and(|m| (1..=12).contains(&m));
                        let w_ok = segs
                            .next()
                            .and_then(|s| s.parse::<u32>().ok())
                            .is_some_and(|w| (1..=5).contains(&w));
                        let d_ok = segs
                            .next()
                            .and_then(|s| s.parse::<u32>().ok())
                            .is_some_and(|d| d <= 6);
                        m_ok && w_ok && d_ok && segs.next().is_none()
                    } else if let Some(j_rest) = date_part.strip_prefix('j') {
                        j_rest.parse::<u32>().is_ok_and(|d| (1..=365).contains(&d))
                    } else {
                        date_part.parse::<u32>().is_ok_and(|d| d <= 365)
                    };
                    if !date_ok {
                        return false;
                    }
                    if let Some(t) = time_part {
                        parse_posix_tz_offset(t).is_some_and(str::is_empty)
                    } else {
                        true
                    }
                }
                (|| -> Option<bool> {
                    let after_std = parse_posix_tz_name(&lower_val)?;
                    let after_off = parse_posix_tz_offset(after_std)?;
                    if after_off.is_empty() {
                        return Some(true);
                    }
                    let after_dst = parse_posix_tz_name(after_off)?;
                    if after_dst.is_empty() {
                        return Some(true);
                    }
                    let after_dst_off = if after_dst.starts_with(',') {
                        after_dst
                    } else {
                        parse_posix_tz_offset(after_dst)?
                    };
                    if after_dst_off.is_empty() {
                        return Some(true);
                    }
                    let rule_str = after_dst_off.strip_prefix(',')?;
                    let (r1, r2) = rule_str.split_once(',')?;
                    Some(parse_posix_dst_rule_part(r1) && parse_posix_dst_rule_part(r2))
                })()
                .unwrap_or(false)
            }
        }
        _ => true,
    };
    if ok {
        GucEnumCheck::Valid
    } else {
        GucEnumCheck::Invalid
    }
}

/// Parse PostgreSQL's documented timeout syntax and normalize it to the
/// integer millisecond representation used by its timeout GUCs.
pub(crate) fn parse_timeout_ms(raw: &str) -> Result<u64, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("timeout value is empty".to_string());
    }

    let bytes = value.as_bytes();
    let (mut number_end, sign) = match bytes.first() {
        Some(b'+') => (1, 1.0),
        Some(b'-') => (1, -1.0),
        _ => (0, 1.0),
    };
    let has_explicit_sign = number_end == 1;
    let unsigned_start = number_end;
    let hexadecimal = bytes
        .get(number_end..number_end + 2)
        .is_some_and(|prefix| prefix == b"0x" || prefix == b"0X");
    if hexadecimal {
        number_end += 2;
        let digits_start = number_end;
        while bytes.get(number_end).is_some_and(u8::is_ascii_hexdigit) {
            number_end += 1;
        }
        if number_end == digits_start {
            return Err(format!("invalid timeout value '{raw}'"));
        }
    } else {
        let mut integer_digits = 0;
        while bytes.get(number_end).is_some_and(u8::is_ascii_digit) {
            number_end += 1;
            integer_digits += 1;
        }
        let mut mantissa_digits = integer_digits;
        if bytes.get(number_end) == Some(&b'.') {
            number_end += 1;
            while bytes.get(number_end).is_some_and(u8::is_ascii_digit) {
                number_end += 1;
                mantissa_digits += 1;
            }
        }
        if mantissa_digits == 0 {
            return Err(format!("invalid timeout value '{raw}'"));
        }
        // PostgreSQL accepts `.5s`, but its signed-number path requires a
        // digit before the decimal point.
        if has_explicit_sign && integer_digits == 0 {
            return Err(format!("invalid timeout value '{raw}'"));
        }
        if matches!(bytes.get(number_end), Some(b'e' | b'E')) {
            number_end += 1;
            if matches!(bytes.get(number_end), Some(b'+' | b'-')) {
                number_end += 1;
            }
            let exponent_start = number_end;
            while bytes.get(number_end).is_some_and(u8::is_ascii_digit) {
                number_end += 1;
            }
            if number_end == exponent_start {
                return Err(format!("invalid timeout value '{raw}'"));
            }
        }
    }
    let (number, unit) = value.split_at(number_end);
    let unsigned_number = &number[unsigned_start..];
    let integer_part_end = unsigned_number
        .find(['.', 'e', 'E'])
        .unwrap_or(unsigned_number.len());
    if !hexadecimal
        && unsigned_number.starts_with('0')
        && unsigned_number[..integer_part_end]
            .bytes()
            .any(|digit| matches!(digit, b'8' | b'9'))
    {
        // PostgreSQL first calls strtol with base 0. An 8 or 9 terminates a
        // leading-octal integer before it can fall back to decimal parsing.
        return Err(format!("invalid timeout value '{raw}'"));
    }
    let numeric = if hexadecimal {
        u64::from_str_radix(&unsigned_number[2..], 16)
            .map(|value| value as f64)
            .map_err(|_| format!("invalid timeout value '{raw}'"))?
    } else if !unsigned_number.contains(['.', 'e', 'E']) && unsigned_number.starts_with('0') {
        u64::from_str_radix(unsigned_number, 8)
            .map(|value| value as f64)
            .map_err(|_| format!("invalid timeout value '{raw}'"))?
    } else {
        unsigned_number
            .parse::<f64>()
            .map_err(|_| format!("invalid timeout value '{raw}'"))?
    };
    let numeric = numeric * sign;
    if !numeric.is_finite() {
        return Err(format!("invalid timeout value '{raw}'"));
    }

    let multiplier = match unit.trim() {
        "" | "ms" => 1.0,
        "us" => 0.001,
        "s" => 1_000.0,
        "min" => 60_000.0,
        "h" => 3_600_000.0,
        "d" => 86_400_000.0,
        _ => return Err(format!("invalid timeout unit in '{raw}'")),
    };
    let milliseconds = numeric * multiplier;
    if !milliseconds.is_finite() || milliseconds > MAX_TIMEOUT_MS as f64 + 0.5 {
        return Err(format!(
            "timeout value '{raw}' exceeds PostgreSQL's maximum"
        ));
    }
    // PostgreSQL's integer GUC parser uses C `rint`, which rounds halfway
    // values to the nearest even integer under its default rounding mode.
    let rounded = milliseconds.round_ties_even();
    if rounded < 0.0 || rounded > MAX_TIMEOUT_MS as f64 {
        return Err(format!(
            "timeout value '{raw}' is outside PostgreSQL's valid range"
        ));
    }
    Ok(rounded as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_documented_time_units_into_milliseconds() {
        assert_eq!(parse_timeout_ms("0").unwrap(), 0);
        assert_eq!(parse_timeout_ms("500").unwrap(), 500);
        assert_eq!(parse_timeout_ms("1500 us").unwrap(), 2);
        assert_eq!(parse_timeout_ms("1.5ms").unwrap(), 2);
        assert_eq!(parse_timeout_ms("2.5ms").unwrap(), 2);
        assert_eq!(parse_timeout_ms("3.5ms").unwrap(), 4);
        assert_eq!(parse_timeout_ms("1e-3s").unwrap(), 1);
        assert_eq!(parse_timeout_ms("0x10ms").unwrap(), 16);
        assert_eq!(parse_timeout_ms("+0x10ms").unwrap(), 16);
        assert_eq!(parse_timeout_ms("010ms").unwrap(), 8);
        assert_eq!(parse_timeout_ms(".5s").unwrap(), 500);
        assert_eq!(parse_timeout_ms("-0.5ms").unwrap(), 0);
        assert_eq!(parse_timeout_ms("-500us").unwrap(), 0);
        assert_eq!(parse_timeout_ms("-0x1us").unwrap(), 0);
        assert_eq!(parse_timeout_ms("1.5s").unwrap(), 1_500);
        assert_eq!(parse_timeout_ms("2min").unwrap(), 120_000);
        assert_eq!(parse_timeout_ms("1h").unwrap(), 3_600_000);
        assert_eq!(parse_timeout_ms("1d").unwrap(), 86_400_000);
    }

    #[test]
    fn rejects_negative_unknown_and_out_of_range_values() {
        assert!(parse_timeout_ms("-1").is_err());
        assert!(parse_timeout_ms("-501us").is_err());
        assert!(parse_timeout_ms("+.5s").is_err());
        assert!(parse_timeout_ms("1sec").is_err());
        assert!(parse_timeout_ms("NaN").is_err());
        assert!(parse_timeout_ms("1e+s").is_err());
        assert!(parse_timeout_ms("09ms").is_err());
        assert!(parse_timeout_ms("08.0ms").is_err());
        assert!(parse_timeout_ms("2147483648ms").is_err());
    }

    #[test]
    fn validate_routine_enum_guc_strips_matched_quotes_and_caps_iso_offset_parts() {
        assert_eq!(
            validate_routine_enum_guc("timezone", "'UTC'"),
            GucEnumCheck::Valid
        );
        assert_eq!(
            validate_routine_enum_guc("timezone", "'+05:30:00'"),
            GucEnumCheck::Valid
        );
        assert_eq!(
            validate_routine_enum_guc("timezone", "'+05:30:00:00'"),
            GucEnumCheck::Invalid
        );
        assert_eq!(
            validate_routine_enum_guc("default_transaction_isolation", "'read committed\""),
            GucEnumCheck::Invalid
        );
    }
}
