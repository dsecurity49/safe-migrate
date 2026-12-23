//! Identifier and qualified-name resolution helpers for the AST visitor.
//!
//! Converts parser tokens, `Path`, `PathRef`, and field expressions into [`Ident`] and
//! [`QualifiedName`] values while preserving PostgreSQL quoting and case-folding semantics.

use super::*;

impl AstVisitor {
    /// Resolves a schema name from a `SchemaRef` node, handling both leaf tokens and wrapped identifiers.
    pub(super) fn resolve_schema_ref(schema_ref: &SchemaRef) -> String {
        schema_ref.ident_token().map_or_else(
            || Self::resolve_identifier_token(schema_ref.syntax().text().to_string()),
            |token| Self::resolve_identifier_token(token.text()),
        )
    }

    pub(crate) fn resolve_identifier_token(text: impl AsRef<str>) -> String {
        Self::identifier_from_token(text).resolve()
    }

    /// Builds an [`Ident`] from raw token text, decoding `U&"..."` unicode-escaped identifiers
    /// and stripping outer double quotes / unescaping `""` for quoted identifiers.
    pub(super) fn identifier_from_token(text: impl AsRef<str>) -> Ident {
        let text = text.as_ref();
        if let Some(inner) = text
            .strip_prefix(['u', 'U'])
            .and_then(|rest| rest.strip_prefix("&\""))
            .and_then(|rest| rest.strip_suffix('"'))
        {
            let unescaped = inner.replace("\"\"", "\"");
            let mut decoded = String::with_capacity(unescaped.len());
            squawk_syntax::unescape::escape_unicode_esc_str(&unescaped, '\\', |_range, res| {
                if let Ok(ch) = res {
                    decoded.push(ch);
                }
            });
            return Ident::new(decoded, true);
        }
        match text
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
        {
            Some(inner) => Ident::new(inner.replace("\"\"", "\""), true),
            None => Ident::new(text.to_string(), false),
        }
    }

    /// Builds an [`Ident`] from already-decoded `squawk-syntax` accessor text without re-decoding.
    pub(super) fn identifier_from_name(text: impl AsRef<str>, quoted: bool) -> Ident {
        Ident::new(text.as_ref().to_string(), quoted)
    }

    fn is_unicode_quoted_node(syntax: &squawk_syntax::SyntaxNode) -> bool {
        let raw = syntax.text().to_string();
        let trimmed = raw.trim_start();
        trimmed
            .strip_prefix(['u', 'U'])
            .is_some_and(|rest| rest.starts_with("&\""))
    }

    pub(super) fn segment_ident(segment: PathSegment) -> Option<Ident> {
        Some(Self::identifier_from_name(
            segment.text(),
            segment.is_quoted() || Self::is_unicode_quoted_node(segment.syntax()),
        ))
    }

    /// Converts a parser `PathRef` (such as `schema.table`) into a [`QualifiedName`].
    pub(super) fn path_ref_to_qualified_name(
        path_ref: &squawk_syntax::ast::PathRef,
    ) -> Option<QualifiedName> {
        let mut segments = Vec::new();
        let mut current_ref = Some(path_ref.clone());

        while let Some(pr) = current_ref {
            if let Some(segment) = pr.segment() {
                segments.push(Self::identifier_from_name(
                    segment.text(),
                    segment.is_quoted() || Self::is_unicode_quoted_node(segment.syntax()),
                ));
            }
            current_ref = pr.qualifier();
        }

        segments.reverse();

        if segments.is_empty() {
            return None;
        }

        let last = segments.len() - 1;
        if segments.len() >= 2 {
            Some(QualifiedName::new(
                Some(segments[last - 1].clone()),
                segments[last].clone(),
            ))
        } else {
            Some(QualifiedName::new(None, segments[last].clone()))
        }
    }

    /// Converts a `NameRef` or dotted `FieldExpr` (such as a function callee) into a [`QualifiedName`].
    pub(super) fn expr_to_qualified_name(expr: ast::Expr) -> Option<QualifiedName> {
        fn collect_segments(expr: ast::Expr, segments: &mut Vec<Ident>) -> bool {
            match expr {
                ast::Expr::NameRef(name) => {
                    segments.push(AstVisitor::identifier_from_name(
                        name.text(),
                        name.is_quoted() || AstVisitor::is_unicode_quoted_node(name.syntax()),
                    ));
                    true
                }
                ast::Expr::FieldExpr(field) => {
                    let Some(base) = field.base() else {
                        return false;
                    };
                    if !collect_segments(base, segments) {
                        return false;
                    }
                    let Some(name) = field.field() else {
                        return false;
                    };
                    segments.push(AstVisitor::identifier_from_name(
                        name.text(),
                        name.is_quoted() || AstVisitor::is_unicode_quoted_node(name.syntax()),
                    ));
                    true
                }
                _ => false,
            }
        }

        let mut segments = Vec::new();
        if !collect_segments(expr, &mut segments) || segments.is_empty() {
            return None;
        }

        let last = segments.len() - 1;
        let schema = if last >= 1 {
            Some(segments[last - 1].clone())
        } else {
            None
        };
        Some(QualifiedName::new(schema, segments[last].clone()))
    }

    /// Converts a parser `Path` node into a [`QualifiedName`].
    pub(super) fn path_to_qualified_name(path: &Path) -> Option<QualifiedName> {
        let mut segments: Vec<Ident> = Vec::new();

        if let Some(pr) = path.qualifier() {
            let mut current_ref = Some(pr);
            while let Some(r) = current_ref {
                if let Some(seg) = r.segment() {
                    segments.push(Self::identifier_from_name(
                        seg.text(),
                        seg.is_quoted() || Self::is_unicode_quoted_node(seg.syntax()),
                    ));
                }
                current_ref = r.qualifier();
            }
            segments.reverse();
        }

        if let Some(ps) = path.segment()
            && let Some(ident) = Self::segment_ident(ps)
        {
            segments.push(ident);
        }

        if segments.is_empty() {
            return None;
        }

        let last = segments.len() - 1;
        if segments.len() >= 2 {
            Some(QualifiedName::new(
                Some(segments[last - 1].clone()),
                segments[last].clone(),
            ))
        } else {
            Some(QualifiedName::new(None, segments[last].clone()))
        }
    }
}
