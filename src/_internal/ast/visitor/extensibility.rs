//! AST extraction for PostgreSQL extensibility DDL:
//! languages, transforms, operators, operator classes/families,
//! collations, conversions, and text search objects.

use super::*;
use crate::_internal::analysis::facts::{
    AlterCollationActionFact, AlterCollationFact, AlterConversionActionFact, AlterConversionFact,
    AlterLanguageActionFact, AlterLanguageFact, AlterOperatorActionFact,
    AlterOperatorClassActionFact, AlterOperatorClassFact, AlterOperatorFact,
    AlterOperatorFamilyActionFact, AlterOperatorFamilyFact, AlterTextSearchActionFact,
    AlterTextSearchFact, CreateCollationFact, CreateConversionFact, CreateLanguageFact,
    CreateOperatorClassFact, CreateOperatorFact, CreateOperatorFamilyFact, CreateTextSearchFact,
    CreateTransformFact, DropCollationFact, DropConversionFact, DropLanguageFact,
    DropOperatorClassFact, DropOperatorFact, DropOperatorFamilyFact, DropTextSearchFact,
    DropTransformFact, OperatorSigFact, TextSearchObjectKind,
};

fn ident_from_raw(raw: &str) -> Ident {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        Ident::new(trimmed[1..trimmed.len() - 1].replace("\"\"", "\""), true)
    } else {
        Ident::new(trimmed, false)
    }
}

impl AstVisitor {
    fn extract_op_qualified_name(op: &ast::Op) -> Option<QualifiedName> {
        let raw = op.syntax().text().to_string();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        // Handle optional schema qualification `schema.op` or `OPERATOR(schema.op)`.
        let stripped = trimmed
            .strip_prefix("OPERATOR(")
            .or_else(|| trimmed.strip_prefix("operator("))
            .and_then(|s| s.strip_suffix(')'))
            .unwrap_or(trimmed)
            .trim();
        if let Some((schema_raw, op_name)) = stripped.split_once('.') {
            let schema_ident = ident_from_raw(schema_raw.trim());
            let name_ident = Ident::new(op_name.trim(), true);
            Some(QualifiedName {
                schema: Some(schema_ident),
                name: name_ident,
            })
        } else {
            Some(QualifiedName {
                schema: None,
                name: Ident::new(stripped, true),
            })
        }
    }

    fn extract_op_sig(sig: &ast::OpSig) -> Option<OperatorSigFact> {
        let name = Self::extract_op_qualified_name(&sig.op()?)?;
        let mut in_parens = false;
        let mut after_comma = false;
        let mut left_type: Option<String> = None;
        let mut right_type: Option<String> = None;
        for el in sig.syntax().children_with_tokens() {
            match el {
                squawk_rowan::NodeOrToken::Token(tok) => match tok.kind() {
                    SyntaxKind::L_PAREN => in_parens = true,
                    SyntaxKind::R_PAREN => break,
                    SyntaxKind::COMMA if in_parens => after_comma = true,
                    _ => {}
                },
                squawk_rowan::NodeOrToken::Node(node) if in_parens => {
                    if let Some(ty) = ast::Type::cast(node) {
                        let text = ty.syntax().text().to_string().trim().to_string();
                        if !after_comma {
                            left_type = Some(text);
                        } else {
                            right_type = Some(text);
                        }
                    }
                }
                _ => {}
            }
        }
        Some(OperatorSigFact {
            name,
            left_type,
            right_type,
        })
    }

    fn parse_attr_qualified_name(raw: &str) -> Option<QualifiedName> {
        let trimmed = raw.trim().trim_matches('\'');
        if trimmed.is_empty() {
            return None;
        }
        if let Some((s, n)) = trimmed.split_once('.') {
            Some(QualifiedName {
                schema: Some(ident_from_raw(s.trim())),
                name: ident_from_raw(n.trim()),
            })
        } else {
            Some(QualifiedName {
                schema: None,
                name: ident_from_raw(trimmed),
            })
        }
    }

    fn extract_using_method_name(using: &ast::UsingMethod) -> Option<String> {
        // `USING btree` -> last non-trivia identifier token after USING.
        let mut saw_using = false;
        for el in using.syntax().children_with_tokens() {
            match el {
                squawk_rowan::NodeOrToken::Token(tok) => {
                    if tok.kind() == SyntaxKind::USING_KW {
                        saw_using = true;
                    } else if saw_using && !tok.kind().is_trivia() {
                        return Some(ident_from_raw(tok.text()).resolve());
                    }
                }
                squawk_rowan::NodeOrToken::Node(n) if saw_using => {
                    let t = n.text().to_string();
                    let trimmed = t.trim();
                    if !trimmed.is_empty() {
                        return Some(ident_from_raw(trimmed).resolve());
                    }
                }
                _ => {}
            }
        }
        None
    }

    // ── Languages ─────────────────────────────────────────────────────────

    pub(super) fn extract_create_language(node: &ast::CreateLanguage) -> Option<StatementFact> {
        let name = Self::resolve_ast_identifier(&node.language()?);
        let has_trusted_marker = node.syntax().text().to_string().contains("/*\x1fT*/");
        let trusted = node.trusted_token().is_some() || has_trusted_marker;
        let handler = node
            .handler_clause()
            .and_then(|c| c.function_name_ref())
            .and_then(|f| f.path_ref())
            .and_then(|p| Self::path_ref_to_qualified_name(&p));
        let inline_handler = node
            .inline_clause()
            .and_then(|c| c.function_name_ref())
            .and_then(|f| f.path_ref())
            .and_then(|p| Self::path_ref_to_qualified_name(&p));
        let validator = node
            .validator_clause()
            .and_then(|c| c.function_name_ref())
            .and_then(|f| f.path_ref())
            .and_then(|p| Self::path_ref_to_qualified_name(&p));
        Some(StatementFact::CreateLanguage(CreateLanguageFact {
            name,
            or_replace: node.or_replace().is_some(),
            trusted,
            handler,
            inline_handler,
            validator,
        }))
    }

    pub(super) fn extract_alter_language(node: &ast::AlterLanguage) -> Option<StatementFact> {
        let name = Self::resolve_ast_identifier(&node.language_ref()?);
        let action = match node.action()? {
            ast::AlterLanguageAction::LanguageRenameTo(r) => {
                AlterLanguageActionFact::RenameTo(Self::resolve_ast_identifier(&r.language()?))
            }
            ast::AlterLanguageAction::OwnerTo(o) => {
                AlterLanguageActionFact::OwnerTo(Self::extract_role(&o.role_ref()?))
            }
        };
        Some(StatementFact::AlterLanguage(AlterLanguageFact {
            name,
            action,
        }))
    }

    pub(super) fn extract_drop_language(node: &ast::DropLanguage) -> Option<StatementFact> {
        let name = Self::resolve_ast_identifier(&node.language_refs().next()?);
        Some(StatementFact::DropLanguage(DropLanguageFact {
            name,
            if_exists: node.if_exists().is_some(),
            cascade: Self::is_cascade(node.drop_behavior()),
        }))
    }

    // ── Transforms ────────────────────────────────────────────────────────

    pub(super) fn extract_create_transform(node: &ast::CreateTransform) -> Option<StatementFact> {
        let type_name = node.ty()?.syntax().text().to_string().trim().to_string();
        let language = Self::resolve_ast_identifier(&node.language_ref()?);
        let mut from_sql = None;
        let mut to_sql = None;
        for tf in node.transform_funcs() {
            match tf {
                ast::TransformFunc::TransformFromFunc(f) => {
                    from_sql = f
                        .function_sig()
                        .and_then(|sig| sig.function_name_ref())
                        .and_then(|n| {
                            Self::parse_attr_qualified_name(&n.syntax().text().to_string())
                        });
                }
                ast::TransformFunc::TransformToFunc(f) => {
                    to_sql = f
                        .function_sig()
                        .and_then(|sig| sig.function_name_ref())
                        .and_then(|n| {
                            Self::parse_attr_qualified_name(&n.syntax().text().to_string())
                        });
                }
            }
        }
        Some(StatementFact::CreateTransform(CreateTransformFact {
            or_replace: node.or_replace().is_some(),
            type_name,
            language,
            from_sql,
            to_sql,
        }))
    }

    pub(super) fn extract_drop_transform(node: &ast::DropTransform) -> Option<StatementFact> {
        let type_name = node.ty()?.syntax().text().to_string().trim().to_string();
        let language = Self::resolve_ast_identifier(&node.language_ref()?);
        Some(StatementFact::DropTransform(DropTransformFact {
            type_name,
            language,
            if_exists: node.if_exists().is_some(),
            cascade: Self::is_cascade(node.drop_behavior()),
        }))
    }

    // ── Operators ─────────────────────────────────────────────────────────

    pub(super) fn extract_create_operator(node: &ast::CreateOperator) -> Option<StatementFact> {
        let name = Self::extract_op_qualified_name(&node.op()?)?;
        let mut left_type = None;
        let mut right_type = None;
        let mut procedure = None;
        if let Some(attrs) = node.attribute_list() {
            for attr in Self::extract_attribute_list(Some(attrs)) {
                match attr.name.to_ascii_lowercase().as_str() {
                    "leftarg" => {
                        left_type = attr
                            .value
                            .map(|v| v.trim().to_string())
                            .filter(|v| !v.eq_ignore_ascii_case("none"));
                    }
                    "rightarg" => {
                        right_type = attr
                            .value
                            .map(|v| v.trim().to_string())
                            .filter(|v| !v.eq_ignore_ascii_case("none"));
                    }
                    "function" | "procedure" => {
                        procedure = attr
                            .value
                            .as_deref()
                            .and_then(Self::parse_attr_qualified_name);
                    }
                    _ => {}
                }
            }
        }
        Some(StatementFact::CreateOperator(CreateOperatorFact {
            name,
            left_type,
            right_type,
            procedure,
        }))
    }

    pub(super) fn extract_alter_operator(node: &ast::AlterOperator) -> Option<StatementFact> {
        let sig = Self::extract_op_sig(&node.op_sig()?)?;
        let action = match node.action()? {
            ast::AlterOperatorAction::OwnerTo(o) => {
                AlterOperatorActionFact::OwnerTo(Self::extract_role(&o.role_ref()?))
            }
            ast::AlterOperatorAction::SetSchema(ss) => {
                AlterOperatorActionFact::SetSchema(Self::resolve_schema_ref(&ss.schema_ref()?))
            }
            ast::AlterOperatorAction::SetOptions(_) => AlterOperatorActionFact::SetOptions,
        };
        Some(StatementFact::AlterOperator(AlterOperatorFact {
            sig,
            action,
        }))
    }

    pub(super) fn extract_drop_operator(node: &ast::DropOperator) -> Option<StatementFact> {
        let sigs: Vec<OperatorSigFact> = node
            .op_sig_list()?
            .op_sigs()
            .filter_map(|s| Self::extract_op_sig(&s))
            .collect();
        if sigs.is_empty() {
            return None;
        }
        Some(StatementFact::DropOperator(DropOperatorFact {
            sigs,
            if_exists: node.if_exists().is_some(),
            cascade: Self::is_cascade(node.drop_behavior()),
        }))
    }

    // ── Operator Classes & Families ───────────────────────────────────────

    pub(super) fn extract_create_operator_class(
        node: &ast::CreateOperatorClass,
    ) -> Option<StatementFact> {
        let name = Self::path_to_qualified_name(&node.op_class_name()?.path()?)?;
        let data_type = node.ty()?.syntax().text().to_string().trim().to_string();
        let method = Self::extract_using_method_name(&node.using_method()?)?;
        let family = node
            .operator_family_clause()
            .and_then(|c| c.op_family_ref())
            .and_then(|r| r.path_ref())
            .and_then(|p| Self::path_ref_to_qualified_name(&p));
        Some(StatementFact::CreateOperatorClass(
            CreateOperatorClassFact {
                name,
                is_default: node.default_token().is_some(),
                data_type,
                method,
                family,
            },
        ))
    }

    pub(super) fn extract_alter_operator_class(
        node: &ast::AlterOperatorClass,
    ) -> Option<StatementFact> {
        let name = Self::path_ref_to_qualified_name(&node.op_class_ref()?.path_ref()?)?;
        let method = Self::extract_using_method_name(&node.using_method()?)?;
        let action = match node.action()? {
            ast::AlterOperatorClassAction::OpClassRenameTo(r) => {
                let new_qn = Self::path_to_qualified_name(&r.op_class_name()?.path()?)?;
                AlterOperatorClassActionFact::RenameTo(new_qn.name.resolve())
            }
            ast::AlterOperatorClassAction::OwnerTo(o) => {
                AlterOperatorClassActionFact::OwnerTo(Self::extract_role(&o.role_ref()?))
            }
            ast::AlterOperatorClassAction::SetSchema(ss) => {
                AlterOperatorClassActionFact::SetSchema(Self::resolve_schema_ref(&ss.schema_ref()?))
            }
        };
        Some(StatementFact::AlterOperatorClass(AlterOperatorClassFact {
            name,
            method,
            action,
        }))
    }

    pub(super) fn extract_drop_operator_class(
        node: &ast::DropOperatorClass,
    ) -> Option<StatementFact> {
        let name = Self::path_ref_to_qualified_name(&node.op_class_ref()?.path_ref()?)?;
        let method = Self::extract_using_method_name(&node.using_method()?)?;
        Some(StatementFact::DropOperatorClass(DropOperatorClassFact {
            name,
            method,
            if_exists: node.if_exists().is_some(),
            cascade: Self::is_cascade(node.drop_behavior()),
        }))
    }

    pub(super) fn extract_create_operator_family(
        node: &ast::CreateOperatorFamily,
    ) -> Option<StatementFact> {
        let name = Self::path_to_qualified_name(&node.op_family_name()?.path()?)?;
        let method = Self::extract_using_method_name(&node.using_method()?)?;
        Some(StatementFact::CreateOperatorFamily(
            CreateOperatorFamilyFact { name, method },
        ))
    }

    pub(super) fn extract_alter_operator_family(
        node: &ast::AlterOperatorFamily,
    ) -> Option<StatementFact> {
        let name = Self::path_ref_to_qualified_name(&node.op_family_ref()?.path_ref()?)?;
        let method = Self::extract_using_method_name(&node.using_method()?)?;
        let action = match node.action()? {
            ast::AlterOperatorFamilyAction::AddOpClassOptions(_) => {
                AlterOperatorFamilyActionFact::AddMembers
            }
            ast::AlterOperatorFamilyAction::DropOpClassOptions(_) => {
                AlterOperatorFamilyActionFact::DropMembers
            }
            ast::AlterOperatorFamilyAction::OpFamilyRenameTo(r) => {
                let new_qn = Self::path_to_qualified_name(&r.op_family_name()?.path()?)?;
                AlterOperatorFamilyActionFact::RenameTo(new_qn.name.resolve())
            }
            ast::AlterOperatorFamilyAction::OwnerTo(o) => {
                AlterOperatorFamilyActionFact::OwnerTo(Self::extract_role(&o.role_ref()?))
            }
            ast::AlterOperatorFamilyAction::SetSchema(ss) => {
                AlterOperatorFamilyActionFact::SetSchema(Self::resolve_schema_ref(
                    &ss.schema_ref()?,
                ))
            }
        };
        Some(StatementFact::AlterOperatorFamily(
            AlterOperatorFamilyFact {
                name,
                method,
                action,
            },
        ))
    }

    pub(super) fn extract_drop_operator_family(
        node: &ast::DropOperatorFamily,
    ) -> Option<StatementFact> {
        let name = Self::path_ref_to_qualified_name(&node.op_family_ref()?.path_ref()?)?;
        let method = Self::extract_using_method_name(&node.using_method()?)?;
        Some(StatementFact::DropOperatorFamily(DropOperatorFamilyFact {
            name,
            method,
            if_exists: node.if_exists().is_some(),
            cascade: Self::is_cascade(node.drop_behavior()),
        }))
    }

    // ── Collations ────────────────────────────────────────────────────────

    pub(super) fn extract_create_collation(node: &ast::CreateCollation) -> Option<StatementFact> {
        let name = Self::path_to_qualified_name(&node.collation()?.path()?)?;
        let from_collation = match node.definition() {
            Some(ast::CreateCollationDefinition::CollationFrom(cf)) => cf
                .collation_ref()
                .and_then(|r| r.path_ref())
                .and_then(|p| Self::path_ref_to_qualified_name(&p)),
            _ => None,
        };
        Some(StatementFact::CreateCollation(CreateCollationFact {
            name,
            if_not_exists: node.if_not_exists().is_some(),
            from_collation,
        }))
    }

    pub(super) fn extract_alter_collation(node: &ast::AlterCollation) -> Option<StatementFact> {
        let name = Self::path_ref_to_qualified_name(&node.collation_ref()?.path_ref()?)?;
        let action = match node.action()? {
            ast::AlterCollationAction::RefreshVersion(_) => {
                AlterCollationActionFact::RefreshVersion
            }
            ast::AlterCollationAction::CollationRenameTo(r) => {
                let new_qn = Self::path_to_qualified_name(&r.collation()?.path()?)?;
                AlterCollationActionFact::RenameTo(new_qn.name.resolve())
            }
            ast::AlterCollationAction::OwnerTo(o) => {
                AlterCollationActionFact::OwnerTo(Self::extract_role(&o.role_ref()?))
            }
            ast::AlterCollationAction::SetSchema(ss) => {
                AlterCollationActionFact::SetSchema(Self::resolve_schema_ref(&ss.schema_ref()?))
            }
        };
        Some(StatementFact::AlterCollation(AlterCollationFact {
            name,
            action,
        }))
    }

    pub(super) fn extract_drop_collation(node: &ast::DropCollation) -> Option<StatementFact> {
        let names = node
            .collation_refs()
            .map(|r| {
                r.path_ref()
                    .and_then(|p| Self::path_ref_to_qualified_name(&p))
            })
            .collect::<Option<Vec<_>>>()?;
        if names.is_empty() {
            return None;
        }
        Some(StatementFact::DropCollation(DropCollationFact {
            names,
            if_exists: node.if_exists().is_some(),
            cascade: Self::is_cascade(node.drop_behavior()),
        }))
    }

    // ── Conversions ───────────────────────────────────────────────────────

    pub(super) fn extract_create_conversion(node: &ast::CreateConversion) -> Option<StatementFact> {
        let name = Self::path_to_qualified_name(&node.conversion()?.path()?)?;
        let literals: Vec<String> = node
            .syntax()
            .children()
            .filter_map(ast::Literal::cast)
            .filter_map(|lit| Self::resolve_string_literal(&lit))
            .collect();
        let source_encoding = literals.first()?.clone();
        let dest_encoding = literals.get(1)?.clone();
        let function = node
            .function_name_ref()
            .and_then(|f| f.path_ref())
            .and_then(|p| Self::path_ref_to_qualified_name(&p));
        Some(StatementFact::CreateConversion(CreateConversionFact {
            name,
            is_default: node.default_token().is_some(),
            source_encoding,
            dest_encoding,
            function,
        }))
    }

    pub(super) fn extract_alter_conversion(node: &ast::AlterConversion) -> Option<StatementFact> {
        let name = Self::path_ref_to_qualified_name(&node.conversion_ref()?.path_ref()?)?;
        let action = match node.action()? {
            ast::AlterConversionAction::ConversionRenameTo(r) => {
                let new_qn = Self::path_to_qualified_name(&r.conversion()?.path()?)?;
                AlterConversionActionFact::RenameTo(new_qn.name.resolve())
            }
            ast::AlterConversionAction::OwnerTo(o) => {
                AlterConversionActionFact::OwnerTo(Self::extract_role(&o.role_ref()?))
            }
            ast::AlterConversionAction::SetSchema(ss) => {
                AlterConversionActionFact::SetSchema(Self::resolve_schema_ref(&ss.schema_ref()?))
            }
        };
        Some(StatementFact::AlterConversion(AlterConversionFact {
            name,
            action,
        }))
    }

    pub(super) fn extract_drop_conversion(node: &ast::DropConversion) -> Option<StatementFact> {
        let name = Self::path_ref_to_qualified_name(&node.conversion_refs().next()?.path_ref()?)?;
        Some(StatementFact::DropConversion(DropConversionFact {
            name,
            if_exists: node.if_exists().is_some(),
            cascade: Self::is_cascade(node.drop_behavior()),
        }))
    }

    // ── Text Search Objects ───────────────────────────────────────────────

    pub(super) fn extract_create_ts_parser(
        node: &ast::CreateTextSearchParser,
    ) -> Option<StatementFact> {
        let name = Self::path_to_qualified_name(&node.text_search_parser()?.path()?)?;
        Some(StatementFact::CreateTextSearch(CreateTextSearchFact {
            kind: TextSearchObjectKind::Parser,
            name,
            template: None,
            parser: None,
            copy_from: None,
        }))
    }

    pub(super) fn extract_alter_ts_parser(
        node: &ast::AlterTextSearchParser,
    ) -> Option<StatementFact> {
        let name = Self::path_ref_to_qualified_name(&node.text_search_parser_ref()?.path_ref()?)?;
        let action = match node.action()? {
            ast::AlterTextSearchParserAction::TextSearchParserRenameTo(r) => {
                let new_qn = Self::path_to_qualified_name(&r.text_search_parser()?.path()?)?;
                AlterTextSearchActionFact::RenameTo(new_qn.name.resolve())
            }
            ast::AlterTextSearchParserAction::SetSchema(ss) => {
                AlterTextSearchActionFact::SetSchema(Self::resolve_schema_ref(&ss.schema_ref()?))
            }
        };
        Some(StatementFact::AlterTextSearch(AlterTextSearchFact {
            kind: TextSearchObjectKind::Parser,
            name,
            action,
        }))
    }

    pub(super) fn extract_drop_ts_parser(
        node: &ast::DropTextSearchParser,
    ) -> Option<StatementFact> {
        let name =
            Self::path_ref_to_qualified_name(&node.text_search_parser_refs().next()?.path_ref()?)?;
        Some(StatementFact::DropTextSearch(DropTextSearchFact {
            kind: TextSearchObjectKind::Parser,
            name,
            if_exists: node.if_exists().is_some(),
            cascade: Self::is_cascade(node.drop_behavior()),
        }))
    }

    pub(super) fn extract_create_ts_template(
        node: &ast::CreateTextSearchTemplate,
    ) -> Option<StatementFact> {
        let name = Self::path_to_qualified_name(&node.text_search_template()?.path()?)?;
        Some(StatementFact::CreateTextSearch(CreateTextSearchFact {
            kind: TextSearchObjectKind::Template,
            name,
            template: None,
            parser: None,
            copy_from: None,
        }))
    }

    pub(super) fn extract_alter_ts_template(
        node: &ast::AlterTextSearchTemplate,
    ) -> Option<StatementFact> {
        let name = Self::path_ref_to_qualified_name(&node.text_search_template_ref()?.path_ref()?)?;
        let action = match node.action()? {
            ast::AlterTextSearchTemplateAction::TextSearchTemplateRenameTo(r) => {
                let new_qn = Self::path_to_qualified_name(&r.text_search_template()?.path()?)?;
                AlterTextSearchActionFact::RenameTo(new_qn.name.resolve())
            }
            ast::AlterTextSearchTemplateAction::SetSchema(ss) => {
                AlterTextSearchActionFact::SetSchema(Self::resolve_schema_ref(&ss.schema_ref()?))
            }
        };
        Some(StatementFact::AlterTextSearch(AlterTextSearchFact {
            kind: TextSearchObjectKind::Template,
            name,
            action,
        }))
    }

    pub(super) fn extract_drop_ts_template(
        node: &ast::DropTextSearchTemplate,
    ) -> Option<StatementFact> {
        let name = Self::path_ref_to_qualified_name(
            &node.text_search_template_refs().next()?.path_ref()?,
        )?;
        Some(StatementFact::DropTextSearch(DropTextSearchFact {
            kind: TextSearchObjectKind::Template,
            name,
            if_exists: node.if_exists().is_some(),
            cascade: Self::is_cascade(node.drop_behavior()),
        }))
    }

    pub(super) fn extract_create_ts_dictionary(
        node: &ast::CreateTextSearchDictionary,
    ) -> Option<StatementFact> {
        let name = Self::path_to_qualified_name(&node.text_search_dictionary()?.path()?)?;
        let mut template = None;
        if let Some(attrs) = node.attribute_list() {
            for attr in Self::extract_attribute_list(Some(attrs)) {
                if attr.name.eq_ignore_ascii_case("template") {
                    template = attr
                        .value
                        .as_deref()
                        .and_then(Self::parse_attr_qualified_name);
                }
            }
        }
        Some(StatementFact::CreateTextSearch(CreateTextSearchFact {
            kind: TextSearchObjectKind::Dictionary,
            name,
            template,
            parser: None,
            copy_from: None,
        }))
    }

    pub(super) fn extract_alter_ts_dictionary(
        node: &ast::AlterTextSearchDictionary,
    ) -> Option<StatementFact> {
        let name =
            Self::path_ref_to_qualified_name(&node.text_search_dictionary_ref()?.path_ref()?)?;
        let action = match node.action()? {
            ast::AlterTextSearchDictionaryAction::AttributeList(_) => {
                AlterTextSearchActionFact::Options
            }
            ast::AlterTextSearchDictionaryAction::OwnerTo(o) => {
                AlterTextSearchActionFact::OwnerTo(Self::extract_role(&o.role_ref()?))
            }
            ast::AlterTextSearchDictionaryAction::SetSchema(ss) => {
                AlterTextSearchActionFact::SetSchema(Self::resolve_schema_ref(&ss.schema_ref()?))
            }
            ast::AlterTextSearchDictionaryAction::TextSearchDictionaryRenameTo(r) => {
                let new_qn = Self::path_to_qualified_name(&r.text_search_dictionary()?.path()?)?;
                AlterTextSearchActionFact::RenameTo(new_qn.name.resolve())
            }
        };
        Some(StatementFact::AlterTextSearch(AlterTextSearchFact {
            kind: TextSearchObjectKind::Dictionary,
            name,
            action,
        }))
    }

    pub(super) fn extract_drop_ts_dictionary(
        node: &ast::DropTextSearchDict,
    ) -> Option<StatementFact> {
        let name = Self::path_ref_to_qualified_name(
            &node.text_search_dictionary_refs().next()?.path_ref()?,
        )?;
        Some(StatementFact::DropTextSearch(DropTextSearchFact {
            kind: TextSearchObjectKind::Dictionary,
            name,
            if_exists: node.if_exists().is_some(),
            cascade: Self::is_cascade(node.drop_behavior()),
        }))
    }

    pub(super) fn extract_create_ts_configuration(
        node: &ast::CreateTextSearchConfiguration,
    ) -> Option<StatementFact> {
        let name = Self::path_to_qualified_name(&node.text_search_configuration()?.path()?)?;
        let mut parser = None;
        let mut copy_from = None;
        if let Some(attrs) = node.attribute_list() {
            for attr in Self::extract_attribute_list(Some(attrs)) {
                match attr.name.to_ascii_lowercase().as_str() {
                    "parser" => {
                        parser = attr
                            .value
                            .as_deref()
                            .and_then(Self::parse_attr_qualified_name);
                    }
                    "copy" => {
                        copy_from = attr
                            .value
                            .as_deref()
                            .and_then(Self::parse_attr_qualified_name);
                    }
                    _ => {}
                }
            }
        }
        Some(StatementFact::CreateTextSearch(CreateTextSearchFact {
            kind: TextSearchObjectKind::Configuration,
            name,
            template: None,
            parser,
            copy_from,
        }))
    }

    pub(super) fn extract_alter_ts_configuration(
        node: &ast::AlterTextSearchConfiguration,
    ) -> Option<StatementFact> {
        let name =
            Self::path_ref_to_qualified_name(&node.text_search_configuration_ref()?.path_ref()?)?;
        let action = match node.action()? {
            ast::AlterTextSearchConfigurationAction::AddMapping(m) => {
                let dictionaries = m
                    .text_search_dictionary_refs()
                    .filter_map(|r| {
                        r.path_ref()
                            .and_then(|p| Self::path_ref_to_qualified_name(&p))
                    })
                    .collect();
                AlterTextSearchActionFact::AddMapping { dictionaries }
            }
            ast::AlterTextSearchConfigurationAction::AlterMapping(m) => {
                let dictionaries = m
                    .text_search_dictionary_refs()
                    .filter_map(|r| {
                        r.path_ref()
                            .and_then(|p| Self::path_ref_to_qualified_name(&p))
                    })
                    .collect();
                AlterTextSearchActionFact::AlterMapping { dictionaries }
            }
            ast::AlterTextSearchConfigurationAction::DropMapping(_) => {
                AlterTextSearchActionFact::DropMapping
            }
            ast::AlterTextSearchConfigurationAction::OwnerTo(o) => {
                AlterTextSearchActionFact::OwnerTo(Self::extract_role(&o.role_ref()?))
            }
            ast::AlterTextSearchConfigurationAction::SetSchema(ss) => {
                AlterTextSearchActionFact::SetSchema(Self::resolve_schema_ref(&ss.schema_ref()?))
            }
            ast::AlterTextSearchConfigurationAction::TextSearchConfigurationRenameTo(r) => {
                let new_qn = Self::path_to_qualified_name(&r.text_search_configuration()?.path()?)?;
                AlterTextSearchActionFact::RenameTo(new_qn.name.resolve())
            }
        };
        Some(StatementFact::AlterTextSearch(AlterTextSearchFact {
            kind: TextSearchObjectKind::Configuration,
            name,
            action,
        }))
    }

    pub(super) fn extract_drop_ts_configuration(
        node: &ast::DropTextSearchConfig,
    ) -> Option<StatementFact> {
        let name = Self::path_ref_to_qualified_name(
            &node.text_search_configuration_refs().next()?.path_ref()?,
        )?;
        Some(StatementFact::DropTextSearch(DropTextSearchFact {
            kind: TextSearchObjectKind::Configuration,
            name,
            if_exists: node.if_exists().is_some(),
            cascade: Self::is_cascade(node.drop_behavior()),
        }))
    }
}
