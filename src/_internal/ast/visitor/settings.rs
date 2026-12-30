//! AST extraction for session configuration and role switching (`SET`, `RESET`, `SET ROLE`, `SET SESSION AUTHORIZATION`).

use super::*;

impl AstVisitor {
    /// Extracts `SET [LOCAL]` statements for `search_path`, `lock_timeout`, `statement_timeout`,
    /// `check_function_bodies`, and `application_name`.
    pub(super) fn extract_set(node: &Set) -> Option<StatementFact> {
        use squawk_syntax::ast::SetTarget;
        let target = node.set_target()?;
        match target {
            SetTarget::SetConfig(sc) => {
                let setting_name = sc
                    .config_parameter_ref()
                    .and_then(|cpr| cpr.path_ref())
                    .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
                    .filter(|qn| qn.schema.is_none())?
                    .name
                    .resolve()
                    .to_lowercase();
                let local = Self::is_local(node.set_scope());

                if setting_name == "search_path" {
                    return match sc.config_assignment() {
                        Some(ast::ConfigAssignment::ToConfigValue(assignment))
                            if assignment.default_token().is_some() =>
                        {
                            Some(StatementFact::SetSearchPath {
                                target: SearchPathTarget::Default,
                                local,
                            })
                        }
                        Some(ast::ConfigAssignment::ToConfigValue(assignment)) => {
                            let schemas: Vec<String> = assignment
                                .config_values()
                                .filter_map(|value| match value {
                                    ast::ConfigValue::ConfigValueName(name) => name
                                        .syntax()
                                        .first_token()
                                        .map(|token| Self::resolve_identifier_token(token.text())),
                                    ast::ConfigValue::Literal(literal) => {
                                        Self::resolve_string_literal(&literal)
                                    }
                                    ast::ConfigValue::PrefixExpr(_) => None,
                                })
                                .collect();
                            (!schemas.is_empty()).then_some(StatementFact::SetSearchPath {
                                target: SearchPathTarget::Schemas(schemas),
                                local,
                            })
                        }
                        Some(ast::ConfigAssignment::FromCurrent(_)) => {
                            Some(StatementFact::SetSearchPath {
                                target: SearchPathTarget::Current,
                                local,
                            })
                        }
                        None => None,
                    };
                }

                if matches!(
                    setting_name.as_str(),
                    "standard_conforming_strings" | "escape_string_warning" | "io_workers"
                ) {
                    let value = match sc.config_assignment() {
                        Some(ast::ConfigAssignment::ToConfigValue(assignment))
                            if assignment.default_token().is_none() =>
                        {
                            assignment.config_values().next().and_then(|v| match v {
                                ast::ConfigValue::ConfigValueName(name) => name
                                    .syntax()
                                    .first_token()
                                    .map(|token| Self::resolve_identifier_token(token.text())),
                                ast::ConfigValue::Literal(literal) => {
                                    Self::resolve_string_literal(&literal)
                                        .or_else(|| Some(literal.syntax().text().to_string()))
                                }
                                ast::ConfigValue::PrefixExpr(expr) => {
                                    Some(expr.syntax().text().to_string())
                                }
                            })
                        }
                        _ => None,
                    };
                    return Some(StatementFact::ValidateGuc {
                        name: setting_name,
                        value,
                    });
                }

                if matches!(
                    setting_name.as_str(),
                    "application_name"
                        | "work_mem"
                        | "maintenance_work_mem"
                        | "synchronous_commit"
                        | "client_min_messages"
                        | "extra_float_digits"
                ) {
                    return Some(StatementFact::SchemaNeutralNoop);
                }

                let timeout_setting = match setting_name.as_str() {
                    "lock_timeout" => TimeoutSetting::Lock,
                    "statement_timeout" => TimeoutSetting::Statement,
                    "idle_in_transaction_session_timeout" => TimeoutSetting::IdleInTransaction,
                    "transaction_timeout" => TimeoutSetting::Transaction,
                    "check_function_bodies" => TimeoutSetting::CheckFunctionBodies,
                    "timezone" | "time zone" => TimeoutSetting::TimeZone,
                    _ => return None,
                };
                let value = match sc.config_assignment() {
                    Some(ast::ConfigAssignment::FromCurrent(_)) => TimeoutSettingValue::Current,
                    Some(ast::ConfigAssignment::ToConfigValue(assignment))
                        if assignment.default_token().is_some() =>
                    {
                        TimeoutSettingValue::Default
                    }
                    Some(ast::ConfigAssignment::ToConfigValue(assignment)) => {
                        let values: Vec<String> = assignment
                            .config_values()
                            .filter_map(|value| match value {
                                ast::ConfigValue::ConfigValueName(name) => name
                                    .syntax()
                                    .first_token()
                                    .map(|token| Self::resolve_identifier_token(token.text())),
                                ast::ConfigValue::Literal(literal) => {
                                    Self::resolve_string_literal(&literal)
                                        .or_else(|| Some(literal.syntax().text().to_string()))
                                }
                                ast::ConfigValue::PrefixExpr(expr) => {
                                    Some(expr.syntax().text().to_string())
                                }
                            })
                            .collect();
                        if values.len() != 1 {
                            TimeoutSettingValue::Invalid(sc.syntax().text().to_string())
                        } else if timeout_setting == TimeoutSetting::CheckFunctionBodies {
                            match crate::_internal::analysis::settings::parse_guc_boolean(
                                &values[0],
                            ) {
                                Some(b) => TimeoutSettingValue::Milliseconds(u64::from(b)),
                                None => TimeoutSettingValue::Invalid(
                                    "parameter \"check_function_bodies\" requires a Boolean value"
                                        .to_string(),
                                ),
                            }
                        } else if timeout_setting == TimeoutSetting::TimeZone {
                            TimeoutSettingValue::Milliseconds(u64::from(Self::is_utc_timezone(
                                &values[0],
                            )))
                        } else {
                            match crate::_internal::analysis::settings::parse_timeout_ms(&values[0])
                            {
                                Ok(milliseconds) => TimeoutSettingValue::Milliseconds(milliseconds),
                                Err(error) => TimeoutSettingValue::Invalid(error),
                            }
                        }
                    }
                    None => TimeoutSettingValue::Invalid(sc.syntax().text().to_string()),
                };
                Some(StatementFact::SetTimeout {
                    setting: timeout_setting,
                    value,
                    local,
                })
            }
            SetTarget::SetTimeZone(stz) => {
                let local = Self::is_local(node.set_scope());
                let value = if stz.default_token().is_some() || stz.local_token().is_some() {
                    TimeoutSettingValue::Default
                } else if let Some(cv) = stz.config_value() {
                    let raw = match cv {
                        ast::ConfigValue::ConfigValueName(name) => name
                            .syntax()
                            .first_token()
                            .map(|token| Self::resolve_identifier_token(token.text()))
                            .unwrap_or_default(),
                        ast::ConfigValue::Literal(literal) => {
                            Self::resolve_string_literal(&literal)
                                .unwrap_or_else(|| literal.syntax().text().to_string())
                        }
                        ast::ConfigValue::PrefixExpr(expr) => expr.syntax().text().to_string(),
                    };
                    TimeoutSettingValue::Milliseconds(u64::from(Self::is_utc_timezone(&raw)))
                } else {
                    let raw = stz
                        .syntax()
                        .descendants()
                        .find_map(ast::Literal::cast)
                        .and_then(|lit| Self::resolve_string_literal(&lit))
                        .unwrap_or_else(|| stz.syntax().text().to_string());
                    TimeoutSettingValue::Milliseconds(u64::from(Self::is_utc_timezone(&raw)))
                };
                Some(StatementFact::SetTimeout {
                    setting: TimeoutSetting::TimeZone,
                    value,
                    local,
                })
            }
            _ => None,
        }
    }

    pub(crate) fn is_utc_timezone(raw: &str) -> bool {
        let trimmed = raw.trim();
        // Handle `SET TIME ZONE INTERVAL '0' [HOUR TO MINUTE]` forms.
        let lower_full = trimmed.to_ascii_lowercase();
        if let Some(after_interval) = lower_full
            .find("interval")
            .map(|idx| lower_full[idx + "interval".len()..].trim())
            && let Some(first_quote) = after_interval.find('\'')
            && let Some(rest) = after_interval.get(first_quote + 1..)
            && let Some(end_quote) = rest.find('\'')
        {
            let inner = rest[..end_quote].trim();
            return Self::is_utc_timezone(inner);
        }

        let s = trimmed
            .trim_matches(|c| c == '\'' || c == '"')
            .trim()
            .to_ascii_lowercase();
        if matches!(
            s.as_str(),
            "utc"
                | "etc/utc"
                | "gmt"
                | "etc/gmt"
                | "gmt0"
                | "gmt+0"
                | "gmt-0"
                | "etc/gmt0"
                | "etc/gmt+0"
                | "etc/gmt-0"
                | "utc0"
                | "utc+0"
                | "utc-0"
                | "universal"
                | "etc/universal"
                | "uct"
                | "etc/uct"
                | "zulu"
                | "etc/zulu"
                | "greenwich"
                | "etc/greenwich"
                | "posix/utc"
                | "posix/etc/utc"
                | "posix/gmt"
                | "posix/etc/gmt"
                | "posix/gmt0"
                | "posix/etc/gmt0"
                | "posix/uct"
                | "posix/etc/uct"
                | "posix/universal"
                | "posix/etc/universal"
                | "posix/zulu"
                | "posix/etc/zulu"
                | "posix/greenwich"
                | "posix/etc/greenwich"
                | "<+00>-00"
                | "<-00>+00"
                | "<+00>0"
                | "<-00>0"
                | "z"
        ) {
            return true;
        }
        // Handle signed/unsigned numeric or HH:MM[:SS] zero offsets (including `+ 0`, `0.0`, `00:00:00`).
        let compact: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let unsigned = compact
            .strip_prefix('+')
            .or_else(|| compact.strip_prefix('-'))
            .unwrap_or(compact.as_str());
        if matches!(
            unsigned,
            "0" | "00" | "00:00" | "0:00" | "00:00:00" | "0:00:00"
        ) {
            return true;
        }
        unsigned
            .parse::<f64>()
            .is_ok_and(|n| n.is_finite() && n == 0.0)
    }

    /// Extracts `SELECT [pg_catalog.]set_config(name, value, is_local)` when it sets a tracked GUC.
    pub(super) fn extract_select_set_config(node: &ast::Select) -> Option<StatementFact> {
        if node.from_clause().is_some() || node.filter_clause().is_some() {
            return None;
        }
        let targets: Vec<_> = node.select_clause()?.target_list()?.targets().collect();
        if targets.len() != 1 {
            return None;
        }
        let ast::Expr::CallExpr(call) = targets[0].expr()? else {
            return None;
        };
        let fn_name = call
            .expr()?
            .syntax()
            .text()
            .to_string()
            .trim()
            .to_ascii_lowercase();
        if fn_name != "set_config" && fn_name != "pg_catalog.set_config" {
            return None;
        }
        let args: Vec<_> = call.arg_list()?.args().collect();
        if args.len() != 3 {
            return None;
        }
        let extract_str = |arg: &ast::Arg| -> Option<String> {
            let lit = arg.expr()?.unparen().as_literal()?;
            Self::resolve_string_literal(&lit)
        };
        let setting_name = extract_str(&args[0])?.trim().to_ascii_lowercase();
        let val_str = extract_str(&args[1])?;
        let local = args[2]
            .expr()
            .and_then(|e| e.unparen().as_literal())
            .and_then(|lit| {
                lit.bool_value().or_else(|| {
                    Self::resolve_string_literal(&lit)
                        .and_then(|s| crate::_internal::analysis::settings::parse_guc_boolean(&s))
                })
            })?;

        match setting_name.as_str() {
            "search_path" => {
                let schemas: Vec<String> = val_str
                    .split(',')
                    .map(|s| s.trim().trim_matches('"').to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                Some(StatementFact::SetSearchPath {
                    target: SearchPathTarget::Schemas(schemas),
                    local,
                })
            }
            "lock_timeout" => {
                let value = match crate::_internal::analysis::settings::parse_timeout_ms(&val_str) {
                    Ok(ms) => TimeoutSettingValue::Milliseconds(ms),
                    Err(err) => TimeoutSettingValue::Invalid(err),
                };
                Some(StatementFact::SetTimeout {
                    setting: TimeoutSetting::Lock,
                    value,
                    local,
                })
            }
            "statement_timeout" => {
                let value = match crate::_internal::analysis::settings::parse_timeout_ms(&val_str) {
                    Ok(ms) => TimeoutSettingValue::Milliseconds(ms),
                    Err(err) => TimeoutSettingValue::Invalid(err),
                };
                Some(StatementFact::SetTimeout {
                    setting: TimeoutSetting::Statement,
                    value,
                    local,
                })
            }
            "idle_in_transaction_session_timeout" => {
                let value = match crate::_internal::analysis::settings::parse_timeout_ms(&val_str) {
                    Ok(ms) => TimeoutSettingValue::Milliseconds(ms),
                    Err(err) => TimeoutSettingValue::Invalid(err),
                };
                Some(StatementFact::SetTimeout {
                    setting: TimeoutSetting::IdleInTransaction,
                    value,
                    local,
                })
            }
            "transaction_timeout" => {
                let value = match crate::_internal::analysis::settings::parse_timeout_ms(&val_str) {
                    Ok(ms) => TimeoutSettingValue::Milliseconds(ms),
                    Err(err) => TimeoutSettingValue::Invalid(err),
                };
                Some(StatementFact::SetTimeout {
                    setting: TimeoutSetting::Transaction,
                    value,
                    local,
                })
            }
            "check_function_bodies" => {
                let value = match crate::_internal::analysis::settings::parse_guc_boolean(&val_str)
                {
                    Some(b) => TimeoutSettingValue::Milliseconds(u64::from(b)),
                    None => TimeoutSettingValue::Invalid(
                        "parameter \"check_function_bodies\" requires a Boolean value".to_string(),
                    ),
                };
                Some(StatementFact::SetTimeout {
                    setting: TimeoutSetting::CheckFunctionBodies,
                    value,
                    local,
                })
            }
            "timezone" | "time zone" => Some(StatementFact::SetTimeout {
                setting: TimeoutSetting::TimeZone,
                value: TimeoutSettingValue::Milliseconds(u64::from(Self::is_utc_timezone(
                    &val_str,
                ))),
                local,
            }),
            _ => None,
        }
    }

    /// Extracts `RESET` statements (`RESET ALL` or a specific configuration parameter).
    pub(super) fn extract_reset(node: &ast::Reset) -> Option<StatementFact> {
        use squawk_syntax::ast::ResetTarget;

        let target = match node.reset_target()? {
            ResetTarget::All(_) => ResetSettingTarget::All,
            ResetTarget::ConfigParameterRef(parameter) => {
                let name = parameter
                    .path_ref()
                    .and_then(|path| Self::path_ref_to_qualified_name(&path))
                    .filter(|name| name.schema.is_none())?
                    .name
                    .resolve()
                    .to_lowercase();
                match name.as_str() {
                    "search_path" => ResetSettingTarget::SearchPath,
                    "lock_timeout" => ResetSettingTarget::LockTimeout,
                    "statement_timeout" => ResetSettingTarget::StatementTimeout,
                    "idle_in_transaction_session_timeout" => {
                        ResetSettingTarget::IdleInTransactionSessionTimeout
                    }
                    "transaction_timeout" => ResetSettingTarget::TransactionTimeout,
                    "check_function_bodies" => ResetSettingTarget::CheckFunctionBodies,
                    "timezone" | "time zone" => ResetSettingTarget::TimeZone,
                    "role" => {
                        return Some(StatementFact::SetRole {
                            role: None,
                            local: false,
                            is_session_auth: false,
                        });
                    }
                    "session_authorization" => {
                        return Some(StatementFact::SetRole {
                            role: None,
                            local: false,
                            is_session_auth: true,
                        });
                    }
                    "application_name" => return Some(StatementFact::SchemaNeutralNoop),
                    // An unknown GUC may affect DDL behavior (for example
                    // replication or constraint enforcement). Keep it on the
                    // explicit opaque path instead of silently claiming no
                    // state impact.
                    _ => return None,
                }
            }
            ResetTarget::ResetTimeZone(_) => ResetSettingTarget::TimeZone,
            ResetTarget::ResetTransactionIsolation(_) => {
                return Some(StatementFact::SchemaNeutralNoop);
            }
            ResetTarget::SessionAuthorization(_) => {
                return Some(StatementFact::SetRole {
                    role: None,
                    local: false,
                    is_session_auth: true,
                });
            }
        };
        Some(StatementFact::ResetSettings { target })
    }

    /// Extract `SET [LOCAL] ROLE { rolename | NONE }`.
    pub(super) fn extract_set_role(node: &squawk_syntax::ast::SetRole) -> Option<StatementFact> {
        let local = Self::is_local(node.set_scope());
        let role = match node.set_role_target()? {
            ast::SetRoleTarget::SetRoleNone(_) => None,
            ast::SetRoleTarget::RoleRef(role) => Some(Self::extract_role(&role)),
            ast::SetRoleTarget::Literal(literal) => Self::resolve_string_literal(&literal)
                .filter(|name| !name.is_empty())
                .map(|name| crate::_internal::analysis::facts::RoleFact::Named {
                    name,
                    via_legacy_group_syntax: false,
                }),
        };
        if matches!(
            role,
            Some(
                crate::_internal::analysis::facts::RoleFact::CurrentUser
                    | crate::_internal::analysis::facts::RoleFact::CurrentRole
                    | crate::_internal::analysis::facts::RoleFact::SessionUser
            )
        ) {
            // PostgreSQL's SET ROLE grammar accepts a role name or NONE, not
            // the special role-specification keywords accepted by GRANT and
            // OWNER TO. Squawk currently parses these forms, so leave them
            // unsupported rather than simulating SQL PostgreSQL rejects.
            return None;
        }
        Some(StatementFact::SetRole {
            role,
            local,
            is_session_auth: false,
        })
    }

    /// Extract `SET [LOCAL] SESSION AUTHORIZATION { rolename | DEFAULT }`.
    pub(super) fn extract_set_session_auth(
        node: &squawk_syntax::ast::SetSessionAuth,
    ) -> Option<StatementFact> {
        let local = Self::is_local(node.set_scope());
        let role = match node.set_session_auth_target()? {
            ast::SetSessionAuthTarget::SetSessionAuthDefault(_) => None,
            ast::SetSessionAuthTarget::RoleRef(role) => Some(Self::extract_role(&role)),
            ast::SetSessionAuthTarget::Literal(literal) => Self::resolve_string_literal(&literal)
                .filter(|name| !name.is_empty())
                .map(|name| crate::_internal::analysis::facts::RoleFact::Named {
                    name,
                    via_legacy_group_syntax: false,
                }),
        };
        if matches!(
            role,
            Some(
                crate::_internal::analysis::facts::RoleFact::CurrentUser
                    | crate::_internal::analysis::facts::RoleFact::CurrentRole
                    | crate::_internal::analysis::facts::RoleFact::SessionUser
            )
        ) {
            return None;
        }
        Some(StatementFact::SetRole {
            role,
            local,
            is_session_auth: true,
        })
    }
}
