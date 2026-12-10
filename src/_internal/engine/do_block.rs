//! Static SQL extraction for PL/pgSQL `DO` blocks.
//!
//! PostgreSQL `DO` blocks execute an anonymous procedural code block inside the
//! current (or an implicit single-statement) transaction. Extracting static SQL
//! statements from `DO` bodies lets standard DDL/DML/lock/sleep rules inspect
//! schema changes and `PERFORM pg_sleep(...)` calls hidden inside `DO` blocks
//! while still retaining `opaque-dynamic-sql` awareness.

/// Extract the body text of a `DO [LANGUAGE ...] $$ ... $$` or `DO '...'` statement.
pub(crate) fn extract_do_block_body(raw_sql: &str) -> Option<String> {
    // Top-level `EXECUTE '...'` statements are rewritten by `normalize_execute` with
    // an internal `/*\x1fE*/` marker solely for parsing; keep them opaque.
    if raw_sql.contains("/*\x1fE*/") {
        return None;
    }
    let bytes = raw_sql.as_bytes();
    let mut i = skip_ws_and_comments(bytes, 0);

    // Must start with the `DO` keyword.
    if !starts_with_kw(bytes, i, b"DO") {
        return None;
    }
    i += 2;

    loop {
        i = skip_ws_and_comments(bytes, i);
        if i >= bytes.len() {
            return None;
        }
        // Optional `LANGUAGE <name>` clause before the body string.
        if starts_with_kw(bytes, i, b"LANGUAGE") {
            i = skip_ws_and_comments(bytes, i + b"LANGUAGE".len());
            if i >= bytes.len() {
                return None;
            }
            if bytes[i] == b'\'' {
                i = skip_single_quoted(bytes, i);
            } else if bytes[i] == b'"' {
                i = skip_double_quoted(bytes, i);
            } else {
                while i < bytes.len() && is_ident_cont(bytes[i]) {
                    i += 1;
                }
            }
            continue;
        }
        // Dollar-quoted body: `$tag$...$tag$` or `$$...$$`.
        if bytes[i] == b'$'
            && let Some((content, _end)) = extract_dollar_quoted(raw_sql, i)
        {
            return Some(content.to_string());
        }
        // Single-quoted body: `'...'` or `E'...'` / `e'...'`.
        if bytes[i] == b'\'' {
            let (content, _) = extract_single_quoted(raw_sql, i)?;
            return Some(content);
        }
        if matches!(bytes[i], b'e' | b'E') && bytes.get(i + 1) == Some(&b'\'') {
            let (content, _) = extract_single_quoted(raw_sql, i + 1)?;
            return Some(content);
        }
        return None;
    }
}

/// Extract static SQL statements from a PL/pgSQL `DO` block body.
///
/// Strips comments, splits on top-level semicolons, peels PL/pgSQL control-flow
/// headers (`DECLARE`/`BEGIN`/`END`/`IF ... THEN`/`ELSIF ... THEN`/`ELSE`/
/// `FOR ... LOOP`/`WHILE ... LOOP`/`LOOP`/`EXCEPTION WHEN ... THEN`), rewrites
/// `PERFORM` to `SELECT`, and unwraps static `EXECUTE '<sql>'` literals.
pub(crate) fn extract_static_sql_statements(body: &str) -> Vec<String> {
    let cleaned = strip_comments_preserving_literals(body);
    let raw_segments = split_top_level_semicolons(&cleaned);
    let mut out = Vec::new();
    let mut in_declare_section = false;

    for seg in raw_segments {
        let mut s = seg.trim();
        if s.is_empty() {
            continue;
        }

        // Track top-level `DECLARE ... BEGIN` section: skip variable declarations
        // until `BEGIN` is reached.
        if starts_with_kw(s.as_bytes(), 0, b"DECLARE") {
            if let Some(after_begin) = find_top_level_kw_after(s, b"BEGIN") {
                in_declare_section = false;
                s = after_begin.trim();
            } else {
                in_declare_section = true;
                continue;
            }
        } else if in_declare_section {
            if starts_with_kw(s.as_bytes(), 0, b"BEGIN") {
                in_declare_section = false;
                s = s[b"BEGIN".len()..].trim();
            } else if let Some(after_begin) = find_top_level_kw_after(s, b"BEGIN") {
                in_declare_section = false;
                s = after_begin.trim();
            } else {
                continue;
            }
        }

        collect_statements_from_segment(s, &mut out, 0);
    }

    out
}

fn collect_statements_from_segment(segment: &str, out: &mut Vec<String>, depth: usize) {
    if depth > 4 {
        return;
    }
    let s = peel_plpgsql_prefixes(segment);
    if s.is_empty() {
        return;
    }

    // `PERFORM <expr>` -> `SELECT <expr>` so `PERFORM pg_sleep(...)` is analyzed.
    if starts_with_kw(s.as_bytes(), 0, b"PERFORM") {
        let rest = s[b"PERFORM".len()..].trim();
        if !rest.is_empty() {
            out.push(format!("SELECT {rest};"));
        }
        return;
    }

    // Static `EXECUTE '<sql>'` or `EXECUTE $tag$<sql>$tag$` (without dynamic concat/format).
    if starts_with_kw(s.as_bytes(), 0, b"EXECUTE") {
        let rest = s[b"EXECUTE".len()..].trim();
        if let Some(inner_sql) = extract_sole_string_literal(rest) {
            let nested = extract_static_sql_statements(&inner_sql);
            for stmt in nested {
                out.push(stmt);
            }
            return;
        }
    }

    if starts_with_sql_statement_kw(s) {
        out.push(format!("{s};"));
    }
}

fn peel_plpgsql_prefixes(mut s: &str) -> &str {
    loop {
        s = s.trim();
        if s.is_empty() {
            return "";
        }
        // Strip optional block label `<<label>>`.
        if let Some(rest) = s.strip_prefix("<<")
            && let Some(end) = rest.find(">>")
        {
            s = rest[end + 2..].trim();
            continue;
        }
        let b = s.as_bytes();
        // Pure block-closing keywords carry no statement.
        if starts_with_kw(b, 0, b"END") {
            return "";
        }
        if starts_with_kw(b, 0, b"BEGIN") {
            s = s[b"BEGIN".len()..].trim();
            continue;
        }
        if starts_with_kw(b, 0, b"ELSE") {
            s = s[b"ELSE".len()..].trim();
            continue;
        }
        if starts_with_kw(b, 0, b"LOOP") {
            s = s[b"LOOP".len()..].trim();
            continue;
        }
        if starts_with_kw(b, 0, b"EXCEPTION") {
            let rest = s[b"EXCEPTION".len()..].trim();
            if let Some(after_then) = find_top_level_kw_after(rest, b"THEN") {
                s = after_then.trim();
                continue;
            }
            return "";
        }
        if starts_with_kw(b, 0, b"IF")
            || starts_with_kw(b, 0, b"ELSIF")
            || starts_with_kw(b, 0, b"ELSEIF")
            || starts_with_kw(b, 0, b"WHEN")
        {
            if let Some(after_then) = find_top_level_kw_after(s, b"THEN") {
                s = after_then.trim();
                continue;
            }
            return "";
        }
        if starts_with_kw(b, 0, b"FOR")
            || starts_with_kw(b, 0, b"FOREACH")
            || starts_with_kw(b, 0, b"WHILE")
        {
            if let Some(after_loop) = find_top_level_kw_after(s, b"LOOP") {
                s = after_loop.trim();
                continue;
            }
            return "";
        }
        return s;
    }
}

fn starts_with_sql_statement_kw(s: &str) -> bool {
    const SQL_KWS: &[&[u8]] = &[
        b"ALTER",
        b"CREATE",
        b"DROP",
        b"UPDATE",
        b"DELETE",
        b"INSERT",
        b"TRUNCATE",
        b"LOCK",
        b"VACUUM",
        b"REINDEX",
        b"CLUSTER",
        b"GRANT",
        b"REVOKE",
        b"SET",
        b"RESET",
        b"SELECT",
        b"MERGE",
        b"REFRESH",
        b"COMMENT",
        b"SECURITY",
        b"WITH",
    ];
    let b = s.as_bytes();
    SQL_KWS.iter().any(|kw| starts_with_kw(b, 0, kw))
}

fn extract_sole_string_literal(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes[0] == b'$' {
        let (content, end) = extract_dollar_quoted(s, 0)?;
        if s[end..].trim().is_empty() {
            return Some(content.to_string());
        }
        return None;
    }
    if bytes[0] == b'\'' {
        let (content, end) = extract_single_quoted(s, 0)?;
        if s[end..].trim().is_empty() {
            return Some(content);
        }
        return None;
    }
    if matches!(bytes[0], b'e' | b'E') && bytes.get(1) == Some(&b'\'') {
        let (content, end) = extract_single_quoted(s, 1)?;
        if s[end..].trim().is_empty() {
            return Some(content);
        }
        return None;
    }
    None
}

fn strip_comments_preserving_literals(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' => {
                let end = skip_single_quoted(bytes, i);
                out.push_str(&input[i..end]);
                i = end;
            }
            b'"' => {
                let end = skip_double_quoted(bytes, i);
                out.push_str(&input[i..end]);
                i = end;
            }
            b'$' if !preceded_by_ident(bytes, i) => {
                if let Some((_, end)) = extract_dollar_quoted(input, i) {
                    out.push_str(&input[i..end]);
                    i = end;
                } else {
                    out.push('$');
                    i += 1;
                }
            }
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                out.push(' ');
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i = skip_block_comment(bytes, i);
                out.push(' ');
            }
            _ => {
                let ch = input[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

fn split_top_level_semicolons(input: &str) -> Vec<&str> {
    let bytes = input.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0;
    let mut i = 0;
    let mut paren_depth: usize = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'\'' => i = skip_single_quoted(bytes, i),
            b'"' => i = skip_double_quoted(bytes, i),
            b'$' if !preceded_by_ident(bytes, i) => {
                if let Some((_, end)) = extract_dollar_quoted(input, i) {
                    i = end;
                } else {
                    i += 1;
                }
            }
            b'(' => {
                paren_depth += 1;
                i += 1;
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
            }
            b';' if paren_depth == 0 => {
                parts.push(&input[start..i]);
                i += 1;
                start = i;
            }
            _ => i += 1,
        }
    }
    if start < input.len() {
        parts.push(&input[start..]);
    }
    parts
}

fn find_top_level_kw_after<'a>(input: &'a str, kw: &[u8]) -> Option<&'a str> {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut paren_depth: usize = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' => i = skip_single_quoted(bytes, i),
            b'"' => i = skip_double_quoted(bytes, i),
            b'$' if !preceded_by_ident(bytes, i) => {
                if let Some((_, end)) = extract_dollar_quoted(input, i) {
                    i = end;
                } else {
                    i += 1;
                }
            }
            b'(' => {
                paren_depth += 1;
                i += 1;
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
            }
            _ => {
                if paren_depth == 0 && starts_with_kw(bytes, i, kw) {
                    return Some(&input[i + kw.len()..]);
                }
                i += 1;
            }
        }
    }
    None
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn preceded_by_ident(bytes: &[u8], i: usize) -> bool {
    i > 0 && is_ident_cont(bytes[i - 1])
}

fn starts_with_kw(bytes: &[u8], i: usize, kw: &[u8]) -> bool {
    if preceded_by_ident(bytes, i) {
        return false;
    }
    let Some(slice) = bytes.get(i..i + kw.len()) else {
        return false;
    };
    if !slice.eq_ignore_ascii_case(kw) {
        return false;
    }
    !bytes.get(i + kw.len()).is_some_and(|&b| is_ident_cont(b))
}

fn skip_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
        } else if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i = skip_block_comment(bytes, i);
        } else {
            break;
        }
    }
    i
}

fn skip_block_comment(bytes: &[u8], mut i: usize) -> usize {
    let mut depth = 1usize;
    i += 2;
    while i < bytes.len() && depth > 0 {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    i
}

fn skip_single_quoted(bytes: &[u8], mut i: usize) -> usize {
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            if bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
            } else {
                return i + 1;
            }
        } else {
            i += 1;
        }
    }
    bytes.len()
}

fn skip_double_quoted(bytes: &[u8], mut i: usize) -> usize {
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            if bytes.get(i + 1) == Some(&b'"') {
                i += 2;
            } else {
                return i + 1;
            }
        } else {
            i += 1;
        }
    }
    bytes.len()
}

fn extract_single_quoted(input: &str, start: usize) -> Option<(String, usize)> {
    let bytes = input.as_bytes();
    if bytes.get(start) != Some(&b'\'') {
        return None;
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            if bytes.get(i + 1) == Some(&b'\'') {
                out.push('\'');
                i += 2;
            } else {
                return Some((out, i + 1));
            }
        } else {
            let ch = input[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

fn extract_dollar_quoted(input: &str, start: usize) -> Option<(&str, usize)> {
    let bytes = input.as_bytes();
    if bytes.get(start) != Some(&b'$') {
        return None;
    }
    let mut tag_end = start + 1;
    while tag_end < bytes.len() && bytes[tag_end] != b'$' {
        let b = bytes[tag_end];
        if !(b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        tag_end += 1;
    }
    if tag_end >= bytes.len() || bytes[tag_end] != b'$' {
        return None;
    }
    let tag = &input[start..=tag_end];
    let body_start = tag_end + 1;
    let rel_close = input[body_start..].find(tag)?;
    let body_end = body_start + rel_close;
    Some((&input[body_start..body_end], body_end + tag.len()))
}
