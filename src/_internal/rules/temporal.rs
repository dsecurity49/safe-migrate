//! Pure, deterministic PostgreSQL temporal literal and interval parsing for rule evaluation.
//!
//! Used by partition-bound CHECK implication (`partitions.rs`) and DML selectivity estimation
//! (`dml.rs`) without introducing external date/time crate dependencies.

const MICROS_PER_SEC: i64 = 1_000_000;
const SECS_PER_DAY: i64 = 86_400;

/// Convert a proleptic Gregorian civil date `(y, m, d)` to days since `1970-01-01`
/// (Howard Hinnant's `days_from_civil` algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day < 1 || day > max_day {
        return None;
    }
    // Shift Jan/Feb to the end of the preceding year so leap day falls at the end of the cycle.
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + (doe as i64) - 719_468)
}

fn unquote_literal(raw: &str) -> &str {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

/// Parse a PostgreSQL ISO `date`, `timestamp`, or `timestamptz` literal into UTC microseconds
/// since the Unix epoch.
///
/// When `require_timezone` is `true`, only literals carrying an explicit timezone (`Z` or
/// `[+-]HH[:MM[:SS]]`) are accepted so `timestamptz` comparisons never depend on session TZ.
pub(crate) fn parse_pg_temporal_utc_micros(raw: &str, require_timezone: bool) -> Option<i64> {
    parse_pg_temporal_inner(raw, require_timezone, true)
}

/// Parse a PostgreSQL `date` or `timestamp without time zone` literal into civil microseconds
/// since `1970-01-01 00:00:00`, ignoring any trailing timezone offset just like PostgreSQL's
/// `timestamp_in`.
pub(crate) fn parse_pg_naive_timestamp_micros(raw: &str) -> Option<i64> {
    parse_pg_temporal_inner(raw, false, false)
}

fn parse_pg_temporal_inner(
    raw: &str,
    require_timezone: bool,
    apply_tz_offset: bool,
) -> Option<i64> {
    let s = unquote_literal(raw).trim();
    let bytes = s.as_bytes();
    if bytes.len() < 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let days = days_from_civil(year, month, day)?;

    let rest = s[10..].trim_start();
    if rest.is_empty() {
        if require_timezone {
            return None;
        }
        return days.checked_mul(SECS_PER_DAY)?.checked_mul(MICROS_PER_SEC);
    }

    let time_part = rest
        .strip_prefix('T')
        .or_else(|| rest.strip_prefix('t'))
        .unwrap_or(rest);
    let tb = time_part.as_bytes();
    if tb.len() < 8
        || tb[2] != b':'
        || tb[5] != b':'
        || !tb[0..2].iter().all(u8::is_ascii_digit)
        || !tb[3..5].iter().all(u8::is_ascii_digit)
        || !tb[6..8].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let hour: i64 = time_part[0..2].parse().ok()?;
    let min: i64 = time_part[3..5].parse().ok()?;
    let sec: i64 = time_part[6..8].parse().ok()?;
    if !(0..=24).contains(&hour) || !(0..=59).contains(&min) || !(0..=59).contains(&sec) {
        return None;
    }

    let mut after_sec = &time_part[8..];
    let mut frac_micros: i64 = 0;
    if let Some(dot_rest) = after_sec.strip_prefix('.') {
        let digits_end = dot_rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        let digits = &dot_rest[..digits_end];
        if !digits.is_empty() {
            let mut val: i64 = 0;
            for i in 0..6 {
                let d = digits
                    .as_bytes()
                    .get(i)
                    .map(|b| (b - b'0') as i64)
                    .unwrap_or(0);
                val = val * 10 + d;
            }
            // PostgreSQL stores timestamps at microsecond precision and rounds half-up at the 7th fractional digit.
            if digits.as_bytes().get(6).is_some_and(|b| *b >= b'5') {
                val += 1;
            }
            frac_micros = val;
        }
        after_sec = &dot_rest[digits_end..];
    }
    // PostgreSQL accepts 24:00:00 as end-of-day midnight, but rejects any non-zero minutes/seconds past 24:00.
    if hour == 24 && (min != 0 || sec != 0 || frac_micros != 0) {
        return None;
    }

    let tz = after_sec.trim();
    let tz_offset_secs: i64 = if tz.is_empty() {
        if require_timezone {
            return None;
        }
        0
    } else if tz.eq_ignore_ascii_case("z") || tz.eq_ignore_ascii_case("utc") {
        0
    } else if tz.starts_with('+') || tz.starts_with('-') {
        let sign: i64 = if tz.starts_with('-') { -1 } else { 1 };
        let offset_str = &tz[1..];
        let (oh, om, os): (i64, i64, i64) = if !offset_str.contains(':')
            && offset_str.bytes().all(|b| b.is_ascii_digit())
            && matches!(offset_str.len(), 4 | 6)
        {
            let h = offset_str[0..2].parse().ok()?;
            let m = offset_str[2..4].parse().ok()?;
            let s = if offset_str.len() == 6 {
                offset_str[4..6].parse().ok()?
            } else {
                0
            };
            (h, m, s)
        } else {
            let mut parts = offset_str.split(':');
            let h: i64 = parts.next()?.parse().ok()?;
            let m: i64 = match parts.next() {
                Some(p) => p.parse().ok()?,
                None => 0,
            };
            let s: i64 = match parts.next() {
                Some(p) => p.parse().ok()?,
                None => 0,
            };
            if parts.next().is_some() {
                return None;
            }
            (h, m, s)
        };
        // PostgreSQL caps numeric timezone offsets at +-15:59:59 (MAX_TZDISP_HOUR).
        if oh > 15 || om > 59 || os > 59 {
            return None;
        }
        sign * (oh * 3600 + om * 60 + os)
    } else {
        return None;
    };

    // `timestamp without time zone` parses and discards trailing timezone offsets; `timestamptz` converts to UTC.
    let effective_offset = if apply_tz_offset { tz_offset_secs } else { 0 };
    let total_secs = days
        .checked_mul(SECS_PER_DAY)?
        .checked_add(hour * 3600 + min * 60 + sec)?
        .checked_sub(effective_offset)?;
    total_secs
        .checked_mul(MICROS_PER_SEC)?
        .checked_add(frac_micros)
}

/// Parse a simple PostgreSQL `interval` literal (e.g., `'90 days'`, `'24 hours'`, `'1 year 2 mons'`)
/// into signed microseconds. Uses standard fixed approximations (`1 month = 30 days`, `1 year = 365 days`)
/// suitable for selectivity estimation against `pg_stats.histogram_bounds`.
pub(crate) fn parse_pg_interval_micros(raw: &str) -> Option<i64> {
    let s = unquote_literal(raw).trim();
    if s.is_empty() {
        return None;
    }
    let tokens: Vec<&str> = s.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }
    let mut total_micros: i128 = 0;
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok.contains(':') {
            let (sign, body) = if let Some(rest) = tok.strip_prefix('-') {
                (-1_i128, rest)
            } else if let Some(rest) = tok.strip_prefix('+') {
                (1_i128, rest)
            } else {
                (1_i128, tok)
            };
            let parts: Vec<&str> = body.split(':').collect();
            if !(2..=3).contains(&parts.len()) {
                return None;
            }
            let hours: i128 = parts[0].parse().ok()?;
            let mins: i128 = parts[1].parse().ok()?;
            if !(0..=59).contains(&mins) {
                return None;
            }
            let secs: f64 = if parts.len() == 3 {
                parts[2].parse().ok()?
            } else {
                0.0
            };
            if !secs.is_finite() || !(0.0..60.0).contains(&secs) {
                return None;
            }
            let micros = (hours * 3600 + mins * 60) * (MICROS_PER_SEC as i128)
                + (secs * (MICROS_PER_SEC as f64)).round() as i128;
            total_micros += sign * micros;
            i += 1;
            continue;
        }
        if i + 1 >= tokens.len() {
            return None;
        }
        let qty: f64 = tok.parse().ok()?;
        if !qty.is_finite() {
            return None;
        }
        let unit = tokens[i + 1].to_ascii_lowercase();
        let unit_secs: f64 = match unit.as_str() {
            "us" | "usec" | "usecs" | "microsecond" | "microseconds" => 1e-6,
            "ms" | "msec" | "msecs" | "millisecond" | "milliseconds" => 1e-3,
            "s" | "sec" | "secs" | "second" | "seconds" => 1.0,
            "m" | "min" | "mins" | "minute" | "minutes" => 60.0,
            "h" | "hr" | "hrs" | "hour" | "hours" => 3600.0,
            "d" | "day" | "days" => 86_400.0,
            "w" | "week" | "weeks" => 7.0 * 86_400.0,
            "mon" | "mons" | "month" | "months" => 30.0 * 86_400.0,
            "y" | "yr" | "yrs" | "year" | "years" => 365.0 * 86_400.0,
            _ => return None,
        };
        total_micros += (qty * unit_secs * (MICROS_PER_SEC as f64)).round() as i128;
        i += 2;
    }
    i64::try_from(total_micros).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pg_timestamp_rounds_seventh_fractional_digit_like_postgres() {
        let base = parse_pg_naive_timestamp_micros("'2025-01-01 00:00:00.000001'").unwrap();
        let rounded_up = parse_pg_naive_timestamp_micros("'2025-01-01 00:00:00.0000005'").unwrap();
        let rounded_down =
            parse_pg_naive_timestamp_micros("'2025-01-01 00:00:00.0000004'").unwrap();
        assert_eq!(rounded_up, base);
        assert_eq!(rounded_down, base - 1);

        let midnight = parse_pg_naive_timestamp_micros("'2025-01-02 00:00:00'").unwrap();
        let carry = parse_pg_naive_timestamp_micros("'2025-01-01 23:59:59.9999995'").unwrap();
        assert_eq!(carry, midnight);
    }
}
