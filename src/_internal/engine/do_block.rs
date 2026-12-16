//! Static SQL extraction for PL/pgSQL `DO` blocks.
//!
//! PostgreSQL `DO` blocks execute an anonymous procedural code block inside the
//! current (or an implicit single-statement) transaction. Extracting static SQL
//! statements from `DO` bodies lets standard DDL/DML/lock/sleep rules inspect
//! schema changes and `PERFORM pg_sleep(...)` calls hidden inside `DO` blocks
//! while still retaining `opaque-dynamic-sql` awareness.

pub(crate) struct DoBlockExtraction {
    pub statements: Vec<String>,
    pub statement_is_conditional: Vec<bool>,
    pub has_exception_handler: bool,
    pub has_opaque_plpgsql: bool,
}

/// Extract the body text of a PL/pgSQL `DO [LANGUAGE plpgsql] $$ ... $$` or `DO '...'` statement.
/// Returns `None` for non-PL/pgSQL languages (e.g., `plpython3u`, `plperl`, `sql`).
pub(crate) fn extract_do_block_body(raw_sql: &str) -> Option<String> {
    let bytes = raw_sql.as_bytes();
    let mut i = skip_ws_and_comments(bytes, 0);

    if !starts_with_kw(bytes, i, b"DO") {
        return None;
    }
    i += 2;

    let mut language: Option<String> = None;
    let mut body: Option<String> = None;

    loop {
        i = skip_ws_and_comments(bytes, i);
        if i >= bytes.len() || bytes[i] == b';' {
            break;
        }
        if starts_with_kw(bytes, i, b"LANGUAGE") {
            i = skip_ws_and_comments(bytes, i + b"LANGUAGE".len());
            if i >= bytes.len() {
                return None;
            }
            let (lang, next_i) = read_language_name(raw_sql, i)?;
            language = Some(lang);
            i = next_i;
            continue;
        }
        if body.is_none() {
            if bytes[i] == b'$'
                && let Some((content, end)) = extract_dollar_quoted(raw_sql, i)
            {
                body = Some(content.to_string());
                i = end;
                continue;
            }
            if bytes[i] == b'\'' {
                let (content, end) = extract_single_quoted(raw_sql, i, false)?;
                body = Some(content);
                i = end;
                continue;
            }
            if matches!(bytes[i], b'e' | b'E') && bytes.get(i + 1) == Some(&b'\'') {
                let (content, end) = extract_single_quoted(raw_sql, i + 1, true)?;
                body = Some(content);
                i = end;
                continue;
            }
        }
        break;
    }

    if let Some(lang) = language
        && !lang.eq_ignore_ascii_case("plpgsql")
    {
        return None;
    }
    body
}

fn read_language_name(raw_sql: &str, start: usize) -> Option<(String, usize)> {
    let bytes = raw_sql.as_bytes();
    if bytes[start] == b'\'' {
        return extract_single_quoted(raw_sql, start, false);
    }
    if bytes[start] == b'"' {
        let end = skip_double_quoted(bytes, start);
        let inner = raw_sql.get(start + 1..end.saturating_sub(1))?;
        return Some((inner.replace("\"\"", "\""), end));
    }
    let mut i = start;
    while i < bytes.len() && is_ident_cont(bytes[i]) {
        i += 1;
    }
    if i == start {
        return None;
    }
    Some((raw_sql[start..i].to_string(), i))
}

/// Extract static SQL statements from a PL/pgSQL `DO` block body.
///
/// Strips comments, splits on top-level semicolons, peels PL/pgSQL control-flow
/// headers, rewrites `PERFORM` to `SELECT`, and unwraps static `EXECUTE '<sql>'` literals.
pub(crate) fn extract_static_sql_statements(body: &str) -> DoBlockExtraction {
    let mut out = Vec::new();
    let mut is_cond = Vec::new();
    let mut has_exception_handler = false;
    let mut has_opaque_plpgsql = false;
    extract_static_sql_inner(
        body,
        &mut out,
        &mut is_cond,
        &mut has_exception_handler,
        &mut has_opaque_plpgsql,
        false,
        0,
    );
    DoBlockExtraction {
        statements: out,
        statement_is_conditional: is_cond,
        has_exception_handler,
        has_opaque_plpgsql,
    }
}

fn extract_static_sql_inner(
    body: &str,
    out: &mut Vec<String>,
    is_cond: &mut Vec<bool>,
    has_exception_handler: &mut bool,
    has_opaque_plpgsql: &mut bool,
    parent_conditional: bool,
    depth: usize,
) {
    if depth > 4 {
        return;
    }
    let cleaned = strip_comments_preserving_literals(body);
    let raw_segments = split_top_level_semicolons(&cleaned);
    let mut in_declare_section = false;
    let mut branch_depth: usize = 0;
    let mut loop_depth: usize = 0;
    let mut exception_stack: Vec<bool> = Vec::new();

    for seg in raw_segments {
        let mut s = seg.trim();
        if s.is_empty() {
            continue;
        }
        while let Some(rest) = s.strip_prefix("<<") {
            if let Some(end) = rest.find(">>") {
                s = rest[end + 2..].trim();
            } else {
                break;
            }
        }

        if starts_with_kw(s.as_bytes(), 0, b"DECLARE") {
            if let Some(after_begin) = find_top_level_kw_after(s, b"BEGIN") {
                let decl_part = &s[..s.len() - after_begin.len()];
                if decl_part.contains(":=")
                    || decl_part.contains('=')
                    || decl_part.to_ascii_uppercase().contains(" DEFAULT ")
                {
                    *has_opaque_plpgsql = true;
                }
                in_declare_section = false;
                s = after_begin.trim();
            } else {
                if s.contains(":=")
                    || s.contains('=')
                    || s.to_ascii_uppercase().contains(" DEFAULT ")
                {
                    *has_opaque_plpgsql = true;
                }
                in_declare_section = true;
                continue;
            }
        } else if in_declare_section {
            if starts_with_kw(s.as_bytes(), 0, b"BEGIN") {
                in_declare_section = false;
                s = s[b"BEGIN".len()..].trim();
            } else if let Some(after_begin) = find_top_level_kw_after(s, b"BEGIN") {
                let decl_part = &s[..s.len() - after_begin.len()];
                if decl_part.contains(":=")
                    || decl_part.contains('=')
                    || decl_part.to_ascii_uppercase().contains(" DEFAULT ")
                {
                    *has_opaque_plpgsql = true;
                }
                in_declare_section = false;
                s = after_begin.trim();
            } else {
                if s.contains(":=")
                    || s.contains('=')
                    || s.to_ascii_uppercase().contains(" DEFAULT ")
                {
                    *has_opaque_plpgsql = true;
                }
                continue;
            }
        }

        // Peel any leading `BEGIN` (and labels) before tracking block/branch
        // depth so `BEGIN IF ... THEN s1; s2; END IF;` increments branch_depth
        // and nested `BEGIN ... EXCEPTION ... END;` preserves outer exception state.
        let mut scan = s;
        loop {
            scan = scan.trim_start();
            if let Some(rest) = scan.strip_prefix("<<")
                && let Some(end) = rest.find(">>")
            {
                scan = &rest[end + 2..];
                continue;
            }
            if starts_with_kw(scan.as_bytes(), 0, b"BEGIN") {
                exception_stack.push(false);
                scan = &scan[b"BEGIN".len()..];
                continue;
            }
            break;
        }

        let sb = scan.as_bytes();
        if starts_with_kw(sb, 0, b"END") {
            let after_end = scan[b"END".len()..].trim();
            if starts_with_kw(after_end.as_bytes(), 0, b"IF")
                || starts_with_kw(after_end.as_bytes(), 0, b"CASE")
            {
                branch_depth = branch_depth.saturating_sub(1);
            } else if starts_with_kw(after_end.as_bytes(), 0, b"LOOP") {
                loop_depth = loop_depth.saturating_sub(1);
            } else {
                exception_stack.pop();
            }
            continue;
        }
        if starts_with_kw(sb, 0, b"IF") || starts_with_kw(sb, 0, b"CASE") {
            branch_depth += 1;
            *has_opaque_plpgsql = true;
        }
        if starts_with_kw(sb, 0, b"FOR")
            || starts_with_kw(sb, 0, b"FOREACH")
            || starts_with_kw(sb, 0, b"WHILE")
            || starts_with_kw(sb, 0, b"LOOP")
        {
            loop_depth += 1;
            *has_opaque_plpgsql = true;
        }
        if starts_with_kw(sb, 0, b"EXCEPTION") {
            *has_exception_handler = true;
            *has_opaque_plpgsql = true;
            if let Some(top) = exception_stack.last_mut() {
                *top = true;
            } else {
                exception_stack.push(true);
            }
        }

        let in_exception = exception_stack.iter().any(|&ex| ex);
        let seg_conditional =
            parent_conditional || branch_depth > 0 || loop_depth > 0 || in_exception;
        collect_statements_from_segment(
            s,
            out,
            is_cond,
            has_exception_handler,
            has_opaque_plpgsql,
            seg_conditional,
            depth,
        );
    }
}

fn is_benign_plpgsql_statement(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("NULL")
        || trimmed.eq_ignore_ascii_case("RETURN")
    {
        return true;
    }
    if starts_with_kw(trimmed.as_bytes(), 0, b"RAISE") {
        let rest = trimmed[b"RAISE".len()..].trim_start();
        let rb = rest.as_bytes();
        let kw_len = if starts_with_kw(rb, 0, b"NOTICE") {
            Some(b"NOTICE".len())
        } else if starts_with_kw(rb, 0, b"INFO") {
            Some(b"INFO".len())
        } else if starts_with_kw(rb, 0, b"DEBUG") {
            Some(b"DEBUG".len())
        } else if starts_with_kw(rb, 0, b"LOG") {
            Some(b"LOG".len())
        } else if starts_with_kw(rb, 0, b"WARNING") {
            Some(b"WARNING".len())
        } else {
            None
        };
        if let Some(len) = kw_len {
            // Only a bare string literal message (no format args `, expr` or `USING`) is guaranteed
            // side-effect free; `RAISE NOTICE '%', pg_sleep(1)` executes the argument expression.
            let msg = rest[len..].trim();
            if msg.len() >= 2 && msg.starts_with('\'') && msg.ends_with('\'') {
                let inner = &msg[1..msg.len() - 1];
                let mut chars = inner.chars().peekable();
                let mut clean_single_literal = true;
                while let Some(c) = chars.next() {
                    if c == '\'' {
                        if chars.peek() == Some(&'\'') {
                            chars.next();
                        } else {
                            clean_single_literal = false;
                            break;
                        }
                    }
                }
                return clean_single_literal;
            }
        }
        return false;
    }
    false
}

fn collect_statements_from_segment(
    segment: &str,
    out: &mut Vec<String>,
    is_cond: &mut Vec<bool>,
    has_exception_handler: &mut bool,
    has_opaque_plpgsql: &mut bool,
    seg_conditional: bool,
    depth: usize,
) {
    if depth > 4 {
        return;
    }
    let (s, peeled_branch, peeled_opaque_header) = peel_plpgsql_prefixes(segment);
    if peeled_opaque_header {
        *has_opaque_plpgsql = true;
    }
    let conditional = seg_conditional || peeled_branch;
    if s.is_empty() {
        return;
    }

    // `PERFORM <expr>` -> `SELECT <expr>` so `PERFORM pg_sleep(...)` is analyzed.
    if starts_with_kw(s.as_bytes(), 0, b"PERFORM") {
        let rest = s[b"PERFORM".len()..].trim();
        if !rest.is_empty() {
            out.push(format!("SELECT {rest};"));
            is_cond.push(conditional);
        }
        return;
    }

    // Static `EXECUTE '<sql>' [INTO ...] [USING ...]` (without dynamic concat/format).
    if starts_with_kw(s.as_bytes(), 0, b"EXECUTE") {
        let rest = s[b"EXECUTE".len()..].trim();
        if let Some(inner_sql) = extract_execute_static_literal(rest) {
            extract_static_sql_inner(
                &inner_sql,
                out,
                is_cond,
                has_exception_handler,
                has_opaque_plpgsql,
                conditional,
                depth + 1,
            );
            return;
        }
        *has_opaque_plpgsql = true;
        return;
    }

    if starts_with_sql_statement_kw(s) {
        out.push(format!("{s};"));
        is_cond.push(conditional);
    } else if !is_benign_plpgsql_statement(s) {
        *has_opaque_plpgsql = true;
    }
}

fn peel_plpgsql_prefixes(mut s: &str) -> (&str, bool, bool) {
    let mut saw_branch = false;
    let mut saw_opaque_header = false;
    loop {
        s = s.trim();
        if s.is_empty() {
            return ("", saw_branch, saw_opaque_header);
        }
        if let Some(rest) = s.strip_prefix("<<")
            && let Some(end) = rest.find(">>")
        {
            s = rest[end + 2..].trim();
            continue;
        }
        let b = s.as_bytes();
        if starts_with_kw(b, 0, b"END") {
            return ("", saw_branch, saw_opaque_header);
        }
        if starts_with_kw(b, 0, b"BEGIN") {
            s = s[b"BEGIN".len()..].trim();
            continue;
        }
        if starts_with_kw(b, 0, b"ELSE") {
            saw_branch = true;
            s = s[b"ELSE".len()..].trim();
            continue;
        }
        if starts_with_kw(b, 0, b"LOOP") {
            s = s[b"LOOP".len()..].trim();
            continue;
        }
        if starts_with_kw(b, 0, b"EXCEPTION") {
            saw_branch = true;
            let rest = s[b"EXCEPTION".len()..].trim();
            if let Some(after_then) = find_top_level_kw_after(rest, b"THEN") {
                s = after_then.trim();
                continue;
            }
            return ("", saw_branch, saw_opaque_header);
        }
        if starts_with_kw(b, 0, b"CASE") {
            saw_branch = true;
            let rest = s[b"CASE".len()..].trim();
            if let Some(after_then) = find_top_level_kw_after(rest, b"THEN") {
                s = after_then.trim();
                continue;
            }
            return ("", saw_branch, saw_opaque_header);
        }
        if starts_with_kw(b, 0, b"IF")
            || starts_with_kw(b, 0, b"ELSIF")
            || starts_with_kw(b, 0, b"ELSEIF")
            || starts_with_kw(b, 0, b"WHEN")
        {
            saw_branch = true;
            if let Some(after_then) = find_top_level_kw_after(s, b"THEN") {
                s = after_then.trim();
                continue;
            }
            return ("", saw_branch, saw_opaque_header);
        }
        if starts_with_kw(b, 0, b"FOR")
            || starts_with_kw(b, 0, b"FOREACH")
            || starts_with_kw(b, 0, b"WHILE")
        {
            saw_opaque_header = true;
            if let Some(after_loop) = find_top_level_kw_after(s, b"LOOP") {
                s = after_loop.trim();
                continue;
            }
            return ("", saw_branch, saw_opaque_header);
        }
        return (s, saw_branch, saw_opaque_header);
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
        b"COMMIT",
        b"ROLLBACK",
        b"SAVEPOINT",
        b"START",
        b"ANALYZE",
        b"COPY",
        b"CALL",
        b"REASSIGN",
        b"DO",
    ];
    let b = s.as_bytes();
    SQL_KWS.iter().any(|kw| starts_with_kw(b, 0, kw))
}

fn extract_execute_static_literal(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let (content, end) = if bytes[0] == b'$' {
        let (c, end) = extract_dollar_quoted(s, 0)?;
        (c.to_string(), end)
    } else if bytes[0] == b'\'' {
        extract_single_quoted(s, 0, false)?
    } else if matches!(bytes[0], b'e' | b'E') && bytes.get(1) == Some(&b'\'') {
        extract_single_quoted(s, 1, true)?
    } else {
        return None;
    };
    let tail = s[end..].trim();
    if tail.is_empty()
        || starts_with_kw(tail.as_bytes(), 0, b"USING")
        || starts_with_kw(tail.as_bytes(), 0, b"INTO")
    {
        Some(content)
    } else {
        None
    }
}

fn strip_comments_preserving_literals(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'e' | b'E' if !preceded_by_ident(bytes, i) && bytes.get(i + 1) == Some(&b'\'') => {
                let end = skip_single_quoted(bytes, i + 1, true);
                out.push_str(&input[i..end]);
                i = end;
            }
            b'\'' => {
                let end = skip_single_quoted(bytes, i, false);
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
                let Some(ch) = input[i..].chars().next() else {
                    break;
                };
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
            b'e' | b'E' if !preceded_by_ident(bytes, i) && bytes.get(i + 1) == Some(&b'\'') => {
                i = skip_single_quoted(bytes, i + 1, true);
            }
            b'\'' => i = skip_single_quoted(bytes, i, false),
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
    let mut case_depth: usize = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'e' | b'E' if !preceded_by_ident(bytes, i) && bytes.get(i + 1) == Some(&b'\'') => {
                i = skip_single_quoted(bytes, i + 1, true);
            }
            b'\'' => i = skip_single_quoted(bytes, i, false),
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
                if paren_depth == 0 {
                    if kw.eq_ignore_ascii_case(b"THEN") && starts_with_kw(bytes, i, b"CASE") {
                        case_depth += 1;
                        i += b"CASE".len();
                        continue;
                    }
                    if case_depth > 0 && starts_with_kw(bytes, i, b"END") {
                        case_depth -= 1;
                        i += b"END".len();
                        continue;
                    }
                    if case_depth == 0 && starts_with_kw(bytes, i, kw) {
                        return Some(&input[i + kw.len()..]);
                    }
                }
                i += 1;
            }
        }
    }
    None
}

fn is_ident_cont(b: u8) -> bool {
    b >= 0x80 || b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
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

fn skip_single_quoted(bytes: &[u8], mut i: usize, escape_mode: bool) -> usize {
    i += 1;
    while i < bytes.len() {
        if escape_mode && bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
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

fn extract_single_quoted(input: &str, start: usize, escape_mode: bool) -> Option<(String, usize)> {
    let bytes = input.as_bytes();
    if bytes.get(start) != Some(&b'\'') {
        return None;
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        if escape_mode && bytes[i] == b'\\' {
            i += 1;
            if i < bytes.len() {
                let ch = input[i..].chars().next()?;
                match ch {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'b' => out.push('\x08'),
                    'f' => out.push('\x0c'),
                    '\\' => out.push('\\'),
                    '\'' => out.push('\''),
                    other => out.push(other),
                }
                i += ch.len_utf8();
            }
            continue;
        }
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
    if tag_end < bytes.len() && bytes[tag_end].is_ascii_digit() {
        return None;
    }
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

#[cfg(test)]
mod escape_decoding_tests {
    use super::*;

    #[test]
    fn extract_do_block_body_decodes_e_string_escapes() {
        let sql = r#"DO E'BEGIN\nDROP TABLE t;\nEND;';"#;
        let body = extract_do_block_body(sql).expect("E-string DO body should extract");
        assert!(
            body.contains(
                "BEGIN
DROP TABLE t;
END;"
            ),
            "got: {body:?}"
        );
        let extracted = extract_static_sql_statements(&body);
        assert!(
            extracted
                .statements
                .iter()
                .any(|s| s.contains("DROP TABLE t")),
            "decoded E-string statements must extract DROP TABLE t, got: {:?}",
            extracted.statements
        );
    }
}
