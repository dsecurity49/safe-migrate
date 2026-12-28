//! State transitions for functions and procedures (`CREATE/ALTER/DROP FUNCTION` and `PROCEDURE`).
//!
//! Validates parameter types and defaults, return-type compatibility on `CREATE OR REPLACE`,
//! routine option combinations (`IMMUTABLE`/`STABLE`, `PARALLEL`, `COST`/`ROWS`, `SET` GUCs, `SUPPORT`),
//! and SQL body dependencies.

use super::{AnalysisState, MutationResult, ObjectLookup};
use crate::_internal::analysis::evidence::{EvidenceCode, EvidenceScope};
use crate::_internal::analysis::facts::{
    AlterFunctionAction, FuncOptionFact, ParamModeFact, RetTypeFact, SecurityKind, VolatilityKind,
};
use crate::_internal::analysis::graph::{DependencyEdge, DependencyGraph, DependencyKind};
use crate::_internal::analysis::mutations::{
    AlterFunctionMutation, AlterProcedureMutation, CreateFunctionMutation, CreateProcedureMutation,
    DropFunctionMutation, DropProcedureMutation,
};
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::model::function::{
    FunctionOverlay, FunctionState, RoutineKind, SecurityMode, Volatility,
};
use crate::_internal::model::types::{TypeKind, TypeOverlay};
use std::collections::HashSet;

pub(super) type RoutineLookup = ObjectLookup;

/// A routine a drop would take, with the triggers and views that depend on it.
/// A view entry carries the written name when its reference never resolved to
/// a signature, because such a reference matches every overload of the name.
pub(super) type DropTarget = (
    ObjectId,
    Vec<(ObjectId, ObjectId)>,
    Vec<(ObjectId, Option<ObjectId>)>,
);

/// The `RETURNS` clause a routine's declaration spells.
#[derive(Clone, Debug)]
pub(super) enum DeclaredReturn {
    Record,
    Scalar(String),
    Table,
    None,
}

/// `pg_proc`'s view of a routine's result: `prorettype`, plus the descriptor
/// the output parameters define when that type is the anonymous `record`.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum RoutineResult {
    Void,
    Scalar(String),
    Record(Vec<(Option<String>, String)>),
}

/// The drop command PostgreSQL names in the hint of a replacement error.
pub(super) fn drop_command_for(kind: RoutineKind) -> &'static str {
    match kind {
        RoutineKind::Procedure => "DROP PROCEDURE",
        RoutineKind::Aggregate => "DROP AGGREGATE",
        RoutineKind::Function | RoutineKind::Window => "DROP FUNCTION",
    }
}

impl AnalysisState {
    /// Looks up a routine by its signature [`ObjectId`] and checks whether its [`RoutineKind`] satisfies `expected`.
    pub(super) fn routine_lookup(
        &self,
        id: &ObjectId,
        expected: impl Fn(RoutineKind) -> bool,
    ) -> ObjectLookup {
        if self.lookup_shadowed(id) {
            return ObjectLookup::Unknown;
        }
        match self.local.functions.get(id) {
            Some(FunctionOverlay::Present(routine)) if expected(routine.routine_kind) => {
                ObjectLookup::Present
            }
            Some(FunctionOverlay::Present(_)) => ObjectLookup::WrongKind,
            Some(FunctionOverlay::Dropped) => ObjectLookup::Tombstone,
            None if id.schema == "pg_catalog" => {
                let (bare, arity, args) = match id.name.split_once('(') {
                    Some((b, rest)) => {
                        let inner = rest.trim_end_matches(')').trim();
                        let parsed_args: Vec<&str> = if inner.is_empty() {
                            Vec::new()
                        } else {
                            super::apply_relation::split_top_level(inner, ',')
                                .into_iter()
                                .map(str::trim)
                                .collect()
                        };
                        let count = parsed_args.len();
                        (b, Some(count), Some(parsed_args))
                    }
                    None => (id.name.as_str(), None, None),
                };
                let is_agg = self.local.aggregates.signatures(bare).is_some();
                let is_fn =
                    crate::_internal::model::builtin_routine::is_builtin_pg_catalog_routine_for_version(
                        bare,
                        self.pg_version().num(),
                    );
                let arity_matches = arity.is_none_or(|n| {
                    (is_agg
                        && self
                            .local
                            .aggregates
                            .signatures(bare)
                            .is_some_and(|sigs| {
                                sigs.iter()
                                    .any(|s| s.arguments.len() == n || s.is_variadic_hypothetical())
                            }))
                        || (is_fn
                            && crate::_internal::model::builtin_routine::builtin_pg_catalog_routine_has_arity(
                                bare,
                                n,
                                self.pg_version().num(),
                            )
                            && !args.as_ref().is_some_and(|a| {
                                crate::_internal::model::builtin_routine::builtin_pg_catalog_routine_rejects_arg_types(
                                    bare,
                                    a,
                                )
                            }))
                });
                if !arity_matches {
                    ObjectLookup::AuthoritativelyAbsent
                } else if (is_agg && expected(RoutineKind::Aggregate))
                    || (is_fn && (expected(RoutineKind::Function) || expected(RoutineKind::Window)))
                {
                    ObjectLookup::Unknown
                } else if (is_agg || is_fn)
                    && !(expected(RoutineKind::Aggregate)
                        || expected(RoutineKind::Function)
                        || expected(RoutineKind::Window))
                {
                    ObjectLookup::WrongKind
                } else {
                    ObjectLookup::AuthoritativelyAbsent
                }
            }
            None if self.baseline_covers_family_object(
                id,
                crate::_internal::db::cache::CatalogFamily::Routines,
            ) =>
            {
                ObjectLookup::AuthoritativelyAbsent
            }
            None => ObjectLookup::Unknown,
        }
    }

    /// The return type as `FunctionState` spells it: a scalar type, or the
    /// `TABLE(...)` form `pg_get_function_result` renders.
    pub(super) fn render_routine_return_type(return_type: Option<&RetTypeFact>) -> String {
        return_type
            .map(|return_type| match return_type {
                RetTypeFact::Scalar { ty, .. } => ty.clone(),
                RetTypeFact::Table(columns) => format!(
                    "TABLE({})",
                    columns
                        .iter()
                        .map(|column| {
                            format!(
                                "{} {}",
                                column.name,
                                column.ty.as_deref().unwrap_or("unknown")
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            })
            .unwrap_or_default()
    }

    /// Whether a declaration returns a set, which PostgreSQL records in
    /// `pg_proc.proretset`; `RETURNS TABLE` is set-returning.
    pub(super) fn routine_declares_setof(return_type: Option<&RetTypeFact>) -> bool {
        matches!(
            return_type,
            Some(RetTypeFact::Scalar { setof: true, .. } | RetTypeFact::Table(_))
        )
    }

    /// What PostgreSQL derives from the declaration and its parameters: two or
    /// more output parameters make an anonymous `record`, exactly one makes
    /// that parameter's type, and none leaves the `RETURNS` clause in charge.
    /// A procedure has no clause, so its output parameters alone decide.
    pub(super) fn routine_result(
        kind: RoutineKind,
        parameters: &[crate::_internal::model::function::RoutineParameter],
        declared: DeclaredReturn,
    ) -> RoutineResult {
        let outputs = || {
            parameters
                .iter()
                .filter(|parameter| parameter.mode.is_output())
                .map(|parameter| (parameter.name.clone(), parameter.ty.clone()))
                .collect::<Vec<_>>()
        };
        if kind == RoutineKind::Procedure {
            return if parameters
                .iter()
                .any(|parameter| parameter.mode.is_output())
            {
                RoutineResult::Record(outputs())
            } else {
                RoutineResult::Void
            };
        }
        let outputs = outputs();
        match outputs.len() {
            0 => match declared {
                DeclaredReturn::Record | DeclaredReturn::Table => RoutineResult::Record(Vec::new()),
                DeclaredReturn::Scalar(ty) => RoutineResult::Scalar(ty),
                DeclaredReturn::None => RoutineResult::Void,
            },
            1 if matches!(declared, DeclaredReturn::Record) => RoutineResult::Record(outputs),
            1 => RoutineResult::Scalar(outputs[0].1.clone()),
            _ => RoutineResult::Record(outputs),
        }
    }

    /// Spell every type a result names the way the catalog does, so `int` and
    /// `integer` compare equal.
    pub(super) fn canonicalize_result(
        result: RoutineResult,
        canonical: &impl Fn(&str) -> String,
    ) -> RoutineResult {
        match result {
            RoutineResult::Void => RoutineResult::Void,
            RoutineResult::Scalar(ty) => RoutineResult::Scalar(canonical(&ty)),
            RoutineResult::Record(columns) => RoutineResult::Record(
                columns
                    .into_iter()
                    .map(|(name, ty)| (name, canonical(&ty)))
                    .collect(),
            ),
        }
    }

    /// The declared parameters as `pg_proc` records them: `OUT` parameters and
    /// `RETURNS TABLE` columns included, in declaration order.
    pub(super) fn routine_parameters(
        params: &[crate::_internal::analysis::facts::ParamFact],
        return_type: Option<&RetTypeFact>,
    ) -> Vec<crate::_internal::model::function::RoutineParameter> {
        use crate::_internal::model::function::{ParameterMode, RoutineParameter};
        let mut parameters: Vec<RoutineParameter> = params
            .iter()
            .map(|parameter| RoutineParameter {
                name: parameter.name.clone(),
                mode: match parameter.mode {
                    ParamModeFact::In => ParameterMode::In,
                    ParamModeFact::Out => ParameterMode::Out,
                    ParamModeFact::InOut => ParameterMode::InOut,
                    ParamModeFact::Variadic => ParameterMode::Variadic,
                },
                ty: parameter.ty.clone(),
            })
            .collect();
        // `RETURNS TABLE(a int)` declares output columns the same way, and
        // PostgreSQL records them with the table-column mode after the
        // declared parameters.
        if let Some(RetTypeFact::Table(columns)) = return_type {
            parameters.extend(columns.iter().map(|column| RoutineParameter {
                name: Some(column.name.clone()),
                mode: ParameterMode::Table,
                ty: column.ty.clone().unwrap_or_else(|| "unknown".to_string()),
            }));
        }
        parameters
    }

    /// The parameters that carry a default, counted as `pronargdefaults` is.
    pub(super) fn routine_default_count(
        params: &[crate::_internal::analysis::facts::ParamFact],
        return_type: Option<&RetTypeFact>,
    ) -> u32 {
        let declared = params
            .iter()
            .filter(|parameter| {
                parameter.default.is_some() && !matches!(parameter.mode, ParamModeFact::Out)
            })
            .count();
        let table = match return_type {
            Some(RetTypeFact::Table(columns)) => columns
                .iter()
                .filter(|column| column.default.is_some())
                .count(),
            _ => 0,
        };
        (declared + table) as u32
    }

    /// An existing routine's parameters, or `None` when nothing is known.
    pub(super) fn existing_routine(&self, id: &ObjectId) -> Option<FunctionState> {
        self.local
            .functions
            .get(id)
            .and_then(|overlay| match overlay {
                FunctionOverlay::Present(function) => Some(function.clone()),
                FunctionOverlay::Dropped => None,
            })
    }

    /// The identity constraints `CREATE OR REPLACE` places on an existing
    /// routine. The order and the wording of each rejection follow PostgreSQL.
    pub(super) fn check_routine_replacement(
        &mut self,
        existing: &FunctionState,
        id: &ObjectId,
        params: &[crate::_internal::analysis::facts::ParamFact],
        return_type: Option<&RetTypeFact>,
    ) -> Result<(), MutationResult> {
        let hint = format!(
            "Use {} {} first.",
            drop_command_for(existing.routine_kind),
            id
        );
        let declaration = Self::routine_parameters(params, return_type);

        // A migration may spell a type the way the user wrote it while the
        // catalog reports `format_type`'s spelling, so both sides are reduced
        // through the built-in catalogue before they are compared.
        let canonical = |raw: &str| {
            crate::_internal::analysis::resolver::Resolver::normalize_function_arg_type(
                raw,
                self.builtin_types(),
            )
            .render()
        };
        let declared = match return_type {
            Some(RetTypeFact::Table(_)) => DeclaredReturn::Table,
            Some(RetTypeFact::Scalar { ty, .. }) if canonical(ty) == "record" => {
                DeclaredReturn::Record
            }
            Some(RetTypeFact::Scalar { ty, .. }) => DeclaredReturn::Scalar(ty.clone()),
            None => DeclaredReturn::None,
        };
        let existing_declared = if existing.return_type.is_empty() {
            DeclaredReturn::None
        } else if existing.return_type.starts_with("TABLE(") {
            DeclaredReturn::Table
        } else if existing.return_type == "record" {
            DeclaredReturn::Record
        } else {
            DeclaredReturn::Scalar(existing.return_type.clone())
        };
        let new_result = Self::canonicalize_result(
            Self::routine_result(existing.routine_kind, &declaration, declared),
            &canonical,
        );
        let existing_result = Self::canonicalize_result(
            Self::routine_result(
                existing.routine_kind,
                &existing.parameters,
                existing_declared,
            ),
            &canonical,
        );

        // PostgreSQL reports a changed `prorettype`/`proretset` and a changed
        // output-parameter descriptor as different refusals.
        let category_message = if existing.routine_kind == RoutineKind::Procedure {
            "cannot change whether a procedure has output parameters"
        } else {
            "cannot change return type of existing function"
        };
        let refusal = match (&new_result, &existing_result) {
            _ if Self::routine_declares_setof(return_type) != existing.returns_set => {
                Some(category_message.to_string())
            }
            (RoutineResult::Record(new_columns), RoutineResult::Record(old_columns)) => {
                (new_columns != old_columns).then(|| {
                    "cannot change return type of existing function; \
                     row type defined by OUT parameters is different"
                        .to_string()
                })
            }
            (new_result, existing_result) => {
                (new_result != existing_result).then(|| category_message.to_string())
            }
        };
        if let Some(message) = refusal {
            return Err(MutationResult::conflict(format!("{message}; {hint}")));
        }

        // A parameter that already carries a name keeps it; PostgreSQL allows a
        // formerly unnamed input to be given one.
        let inputs = |parameters: &[crate::_internal::model::function::RoutineParameter]| {
            parameters
                .iter()
                .filter(|parameter| parameter.mode.is_input())
                .map(|parameter| parameter.name.clone())
                .collect::<Vec<_>>()
        };
        let previous_inputs = inputs(&existing.parameters);
        let new_inputs = inputs(&declaration);
        for (position, old_name) in previous_inputs.iter().enumerate() {
            let Some(old_name) = old_name else {
                continue;
            };
            match new_inputs.get(position) {
                Some(Some(new_name)) if new_name == old_name => {}
                _ => {
                    return Err(MutationResult::conflict(format!(
                        "cannot change name of input parameter \"{old_name}\"; {hint}"
                    )));
                }
            }
        }

        // Defaults may be added but never removed, because a call that relied on
        // one would stop resolving.
        let new_defaults = Self::routine_default_count(params, return_type);
        if new_defaults < existing.default_count {
            return Err(MutationResult::conflict(format!(
                "cannot remove parameter defaults from existing function; {hint}"
            )));
        }
        // PostgreSQL then compares the type of each retained default. Default
        // expressions are stored as parse trees only the server can type, so
        // with both sides carrying defaults that comparison is undecidable here
        // rather than assumed to hold.
        if existing.default_count > 0 && new_defaults > 0 {
            self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
        }
        Ok(())
    }

    pub(super) fn apply_routine_owner_change(
        &mut self,
        id: &ObjectId,
        owner: &crate::_internal::analysis::facts::RoleFact,
    ) -> MutationResult {
        let Some((owner_name, known)) = self.role_fact_identity(owner) else {
            return self.unresolved(EvidenceCode::UnresolvedReference);
        };
        if known && self.local.roles_known && self.present_role(&owner_name).is_none() {
            return MutationResult::conflict(format!("role '{owner_name}' does not exist"));
        }
        if known && !self.local.roles_known {
            self.taint(
                EvidenceCode::CatalogCoverageIncomplete,
                EvidenceScope::Chain,
            );
        }
        self.snapshot_function(id);
        if let Some(FunctionOverlay::Present(existing)) = self.local.functions.get_mut(id) {
            existing.owner = Some(ObjectId::new("", owner_name));
        }
        MutationResult::Applied
    }

    pub(super) fn apply_routine_depends_on_extension(
        &mut self,
        id: &ObjectId,
        extension: &str,
        is_no: bool,
    ) -> MutationResult {
        match self.local.extensions.get(extension) {
            Some(crate::_internal::model::extension::ExtensionOverlay::Present(_)) => {}
            Some(crate::_internal::model::extension::ExtensionOverlay::Dropped) => {
                return MutationResult::conflict(format!(
                    "extension \"{extension}\" does not exist"
                ));
            }
            None if self.baseline_is_available()
                && self.baseline_has_coverage(
                    crate::_internal::db::cache::CatalogFamily::Extensions,
                ) =>
            {
                return MutationResult::conflict(format!(
                    "extension \"{extension}\" does not exist"
                ));
            }
            None => {
                self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
            }
        }
        self.snapshot_function(id);
        if let Some(FunctionOverlay::Present(existing)) = self.local.functions.get_mut(id) {
            if is_no {
                existing.dependent_extensions.remove(extension);
            } else {
                existing.dependent_extensions.insert(extension.to_string());
            }
        }
        MutationResult::Applied
    }

    /// Validates `CREATE/ALTER FUNCTION` and `PROCEDURE` option clauses, rejecting conflicting duplicate
    /// options, invalid `COST`/`ROWS` values, and invalid `SET` GUC parameters.
    pub(super) fn validate_routine_options(
        &mut self,
        is_procedure: bool,
        returns_set: bool,
        options: &[FuncOptionFact],
    ) -> Result<Vec<ObjectId>, MutationResult> {
        let mut seen_slots = HashSet::new();
        for option in options {
            let slot = match option {
                FuncOptionFact::Volatility(_) => Some("volatility"),
                FuncOptionFact::Strict(_) => Some("strict"),
                FuncOptionFact::Leakproof(_) => Some("leakproof"),
                FuncOptionFact::Security(_) => Some("security"),
                FuncOptionFact::Parallel(_) => Some("parallel"),
                FuncOptionFact::Cost(_) => Some("cost"),
                FuncOptionFact::Rows(_) => Some("rows"),
                FuncOptionFact::Support(_) => Some("support"),
                FuncOptionFact::Language(_) => Some("language"),
                FuncOptionFact::Window => Some("window"),
                FuncOptionFact::As { .. } => Some("as"),
                FuncOptionFact::Set { .. }
                | FuncOptionFact::Reset(_)
                | FuncOptionFact::Transform
                | FuncOptionFact::Unknown => None,
            };
            if let Some(slot) = slot
                && !seen_slots.insert(slot)
            {
                return Err(MutationResult::conflict(
                    "conflicting or redundant options".to_string(),
                ));
            }
        }
        let mut support_functions = Vec::new();
        for option in options {
            if is_procedure
                && matches!(
                    option,
                    FuncOptionFact::Volatility(_)
                        | FuncOptionFact::Strict(_)
                        | FuncOptionFact::Leakproof(_)
                        | FuncOptionFact::Cost(_)
                        | FuncOptionFact::Rows(_)
                        | FuncOptionFact::Support(_)
                        | FuncOptionFact::Parallel(_)
                        | FuncOptionFact::Window
                )
            {
                return Err(MutationResult::conflict(
                    "invalid attribute in procedure definition".to_string(),
                ));
            }
            match option {
                FuncOptionFact::Cost(Some(cost)) if *cost <= 0.0 => {
                    return Err(MutationResult::conflict(
                        "COST must be positive".to_string(),
                    ));
                }
                FuncOptionFact::Rows(rows) => {
                    if let Some(r) = rows
                        && *r <= 0.0
                    {
                        return Err(MutationResult::conflict(
                            "ROWS must be positive".to_string(),
                        ));
                    }
                    if !returns_set {
                        return Err(MutationResult::conflict(
                            "ROWS is not applicable when function does not return a set"
                                .to_string(),
                        ));
                    }
                }
                FuncOptionFact::Parallel(mode) => {
                    if !matches!(
                        mode.to_ascii_lowercase().as_str(),
                        "safe" | "restricted" | "unsafe"
                    ) {
                        return Err(MutationResult::conflict(
                            "parameter \"parallel\" must be SAFE, RESTRICTED, or UNSAFE"
                                .to_string(),
                        ));
                    }
                }
                FuncOptionFact::Support(Some(qname)) => {
                    let bare_name = qname.name.resolve();
                    let sig_name = format!("{bare_name}(internal)");
                    let schema = self.resolve_function_schema(qname, &sig_name);
                    let support_id = ObjectId::new(schema, sig_name);
                    let is_pg_catalog_builtin = qname
                        .schema
                        .as_ref()
                        .is_none_or(|s| s.resolve() == "pg_catalog")
                        && crate::_internal::model::builtin_routine::is_builtin_pg_catalog_support_for_version(
                            &bare_name,
                            self.pg_version().num(),
                        );
                    match self.routine_lookup(&support_id, |kind| kind == RoutineKind::Function) {
                        RoutineLookup::Present => {
                            if let Some(FunctionOverlay::Present(support_fn)) =
                                self.local.functions.get(&support_id)
                                && !support_fn.return_type.is_empty()
                                && !support_fn.return_type.eq_ignore_ascii_case("internal")
                            {
                                return Err(MutationResult::conflict(format!(
                                    "support function {bare_name} must return type internal"
                                )));
                            }
                            support_functions.push(support_id);
                        }
                        RoutineLookup::WrongKind | RoutineLookup::Tombstone => {
                            return Err(MutationResult::conflict(format!(
                                "function '{}' does not exist",
                                support_id
                            )));
                        }
                        RoutineLookup::AuthoritativelyAbsent | RoutineLookup::Unknown
                            if is_pg_catalog_builtin => {}
                        RoutineLookup::AuthoritativelyAbsent => {
                            return Err(MutationResult::conflict(format!(
                                "function '{}' does not exist",
                                support_id
                            )));
                        }
                        RoutineLookup::Unknown => {
                            self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
                        }
                    }
                }
                FuncOptionFact::Set {
                    name,
                    value,
                    from_current_or_default,
                    ..
                } => {
                    let key = name.to_ascii_lowercase();
                    if key == "transaction_timeout"
                        && self.pg_version().num().unwrap_or(180_000) < 170_000
                    {
                        return Err(MutationResult::conflict(format!(
                            "unrecognized configuration parameter \"{name}\""
                        )));
                    }
                    if matches!(
                        key.as_str(),
                        "statement_timeout"
                            | "lock_timeout"
                            | "idle_in_transaction_session_timeout"
                            | "transaction_timeout"
                    ) {
                        if !*from_current_or_default
                            && !value.as_deref().is_some_and(|v| {
                                crate::_internal::analysis::settings::parse_timeout_ms(v).is_ok()
                            })
                        {
                            return Err(MutationResult::conflict(format!(
                                "invalid value for parameter \"{name}\""
                            )));
                        }
                    } else if matches!(
                        key.as_str(),
                        "work_mem" | "temp_buffers" | "maintenance_work_mem"
                    ) {
                        if !*from_current_or_default
                            && !value
                                .as_deref()
                                .is_some_and(|v| self.validate_routine_memory_guc(&key, v))
                        {
                            return Err(MutationResult::conflict(format!(
                                "invalid value for parameter \"{name}\""
                            )));
                        }
                    } else if matches!(
                        key.as_str(),
                        "check_function_bodies"
                            | "row_security"
                            | "jit"
                            | "enable_seqscan"
                            | "enable_indexscan"
                            | "enable_bitmapscan"
                            | "enable_hashjoin"
                            | "enable_mergejoin"
                            | "enable_nestloop"
                            | "default_transaction_read_only"
                            | "default_transaction_deferrable"
                    ) {
                        if !*from_current_or_default
                            && !value
                                .as_deref()
                                .and_then(crate::_internal::analysis::settings::parse_guc_boolean)
                                .is_some()
                        {
                            return Err(MutationResult::conflict(format!(
                                "invalid value for parameter \"{name}\""
                            )));
                        }
                    } else if matches!(
                        key.as_str(),
                        "default_transaction_isolation"
                            | "client_min_messages"
                            | "log_min_messages"
                            | "intervalstyle"
                            | "datestyle"
                            | "timezone"
                    ) {
                        if !*from_current_or_default {
                            use crate::_internal::analysis::settings::{
                                GucEnumCheck, validate_routine_enum_guc,
                            };
                            match validate_routine_enum_guc(&key, value.as_deref().unwrap_or("")) {
                                GucEnumCheck::Valid => {}
                                GucEnumCheck::ValidRequiresRuntimeTzDb => {
                                    self.taint(
                                        EvidenceCode::UnsupportedSemantics,
                                        EvidenceScope::Chain,
                                    );
                                }
                                GucEnumCheck::Invalid => {
                                    return Err(MutationResult::conflict(format!(
                                        "invalid value for parameter \"{name}\""
                                    )));
                                }
                            }
                        }
                    } else if key == "role" {
                        if !*from_current_or_default {
                            let role_val = value
                                .as_deref()
                                .unwrap_or("")
                                .trim()
                                .trim_matches('\'')
                                .trim_matches('"')
                                .trim();
                            if role_val.is_empty() {
                                return Err(MutationResult::conflict(
                                    "invalid value for parameter \"role\"".to_string(),
                                ));
                            }
                            if role_val != "none" {
                                if self.local.roles_known {
                                    if self.present_role(role_val).is_none() {
                                        return Err(MutationResult::conflict(format!(
                                            "role \"{role_val}\" does not exist"
                                        )));
                                    }
                                } else {
                                    self.taint(
                                        EvidenceCode::CatalogCoverageIncomplete,
                                        EvidenceScope::Chain,
                                    );
                                }
                            }
                        }
                    } else if !matches!(key.as_str(), "search_path" | "application_name") {
                        self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
                    }
                }
                _ => {}
            }
        }
        Ok(support_functions)
    }

    fn effective_routine_check_function_bodies(&self, options: &[FuncOptionFact]) -> bool {
        if !self.local.check_function_bodies.effective {
            return false;
        }
        let mut enabled = true;
        for opt in options {
            match opt {
                FuncOptionFact::Set {
                    name,
                    value,
                    from_current_or_default,
                    ..
                } if name.eq_ignore_ascii_case("check_function_bodies") => {
                    if *from_current_or_default {
                        enabled = self.local.check_function_bodies.effective;
                    } else if let Some(v) = value
                        .as_deref()
                        .and_then(crate::_internal::analysis::settings::parse_guc_boolean)
                    {
                        enabled = v;
                    }
                }
                FuncOptionFact::Reset(target)
                    if target.eq_ignore_ascii_case("check_function_bodies")
                        || target.eq_ignore_ascii_case("all") =>
                {
                    enabled = self.local.check_function_bodies.default;
                }
                _ => {}
            }
        }
        enabled
    }

    /// Create or replace a function, enforcing replacement identity rules.
    pub(super) fn validate_input_parameter_default_order(
        params: &[crate::_internal::analysis::facts::ParamFact],
    ) -> Option<MutationResult> {
        let mut seen_input_default = false;
        for param in params {
            if matches!(
                param.mode,
                ParamModeFact::In | ParamModeFact::InOut | ParamModeFact::Variadic
            ) {
                if param.default.is_some() {
                    seen_input_default = true;
                } else if seen_input_default {
                    return Some(MutationResult::conflict(
                        "input parameters after one with a default value must also have defaults"
                            .to_string(),
                    ));
                }
            }
        }
        None
    }

    pub(super) fn apply_create_function(
        &mut self,
        function: &CreateFunctionMutation,
    ) -> MutationResult {
        if let Some(conflict) = Self::validate_input_parameter_default_order(&function.params) {
            return conflict;
        }
        if let Some(conflict) = self.validate_variadic_parameters(&function.params) {
            return conflict;
        }
        if self.baseline_is_available()
            && self.baseline_has_coverage(crate::_internal::db::cache::CatalogFamily::Types)
        {
            for param in &function.params {
                let raw = param.ty.trim();
                let bare = raw.trim_end_matches("[]").trim();
                let low = bare.to_ascii_lowercase();
                let is_pseudo = matches!(
                    low.as_str(),
                    "any"
                        | "anyelement"
                        | "anyarray"
                        | "anynonarray"
                        | "anyenum"
                        | "anyrange"
                        | "anymultirange"
                        | "anycompatible"
                        | "anycompatiblearray"
                        | "anycompatiblenonarray"
                        | "anycompatiblerange"
                        | "anycompatiblemultirange"
                        | "cstring"
                        | "internal"
                        | "language_handler"
                        | "fdw_handler"
                        | "table_am_handler"
                        | "index_am_handler"
                        | "tsm_handler"
                        | "record"
                        | "trigger"
                        | "event_trigger"
                        | "pg_ddl_command"
                        | "void"
                        | "unknown"
                        | "opaque"
                        | "regclass"
                        | "regtype"
                        | "regproc"
                        | "regprocedure"
                        | "regoper"
                        | "regoperator"
                        | "regconfig"
                        | "regdictionary"
                        | "regnamespace"
                        | "regrole"
                        | "regcollation"
                );
                let is_row_type = {
                    let (sch_opt, rel_name) = match bare.rsplit_once('.') {
                        Some((s, n)) => {
                            (Some(s.trim().trim_matches('"')), n.trim().trim_matches('"'))
                        }
                        None => (None, bare.trim_matches('"')),
                    };
                    if let Some(s) = sch_opt {
                        self.local
                            .relations
                            .contains_key(&ObjectId::new(s, rel_name))
                    } else {
                        self.local.search_path.iter().any(|e| {
                            e.name().is_some_and(|s| {
                                self.local
                                    .relations
                                    .contains_key(&ObjectId::new(s, rel_name))
                            })
                        })
                    }
                };
                if !is_pseudo && !is_row_type && !self.declared_type_resolves(raw) {
                    return MutationResult::conflict(format!(
                        "type \"{}\" does not exist",
                        param.ty
                    ));
                }
            }
        }
        if let Err(result) = self.ensure_creation_target(&function.id) {
            return result;
        }
        let routine_kind = if function
            .options
            .iter()
            .any(|option| matches!(option, FuncOptionFact::Window))
        {
            RoutineKind::Window
        } else {
            RoutineKind::Function
        };
        match self.routine_lookup(&function.id, |kind| kind == routine_kind) {
            RoutineLookup::Present if !function.or_replace => {
                return MutationResult::conflict(format!(
                    "routine '{}' already exists",
                    function.id
                ));
            }
            // PostgreSQL reports these differently: a plain `CREATE` collides
            // on the routine's identity, while `OR REPLACE` reaches the kind
            // check inside the dependency update.
            RoutineLookup::WrongKind if function.or_replace => {
                return MutationResult::conflict(format!(
                    "cannot change routine kind for '{}'",
                    function.id
                ));
            }
            RoutineLookup::WrongKind => {
                return MutationResult::conflict(format!(
                    "routine '{}' already exists",
                    function.id
                ));
            }
            RoutineLookup::Unknown => {
                self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
            }
            _ => {}
        }
        if function.or_replace
            && let Some(existing) = self.existing_routine(&function.id)
            && let Err(result) = self.check_routine_replacement(
                &existing,
                &function.id,
                &function.params,
                function.return_type.as_ref(),
            )
        {
            return result;
        }
        let returns_set = Self::routine_declares_setof(function.return_type.as_ref());
        let support_functions =
            match self.validate_routine_options(false, returns_set, &function.options) {
                Ok(support) => support,
                Err(result) => return result,
            };
        let check_body = !function
            .options
            .iter()
            .any(|opt| matches!(opt, FuncOptionFact::As { .. }))
            || self.effective_routine_check_function_bodies(&function.options);
        if check_body
            && let Err(result) = self.validate_routine_body(
                false,
                &function.params,
                function.return_type.as_ref(),
                &function.validation_dependencies,
            )
        {
            return result;
        }
        self.snapshot_function(&function.id);
        self.snapshot_generation_counter();
        self.local.generation_counter += 1;

        let volatility = function
            .options
            .iter()
            .find_map(|option| match option {
                FuncOptionFact::Volatility(volatility) => Some(match volatility {
                    VolatilityKind::Volatile => Volatility::Volatile,
                    VolatilityKind::Stable => Volatility::Stable,
                    VolatilityKind::Immutable => Volatility::Immutable,
                }),
                _ => None,
            })
            .unwrap_or(Volatility::Volatile);
        let security = function
            .options
            .iter()
            .find_map(|option| match option {
                FuncOptionFact::Security(security) => Some(match security {
                    SecurityKind::Invoker => SecurityMode::Invoker,
                    SecurityKind::Definer => SecurityMode::Definer,
                }),
                _ => None,
            })
            .unwrap_or(SecurityMode::Invoker);
        let language = function
            .options
            .iter()
            .find_map(|option| match option {
                FuncOptionFact::Language(language) => Some(language.clone()),
                _ => None,
            })
            .unwrap_or_else(|| "sql".to_string());
        let is_known_language = matches!(
            language.to_ascii_lowercase().as_str(),
            "sql"
                | "plpgsql"
                | "c"
                | "internal"
                | "plpython3u"
                | "plpythonu"
                | "plperl"
                | "plperlu"
                | "pltcl"
                | "pltclu"
                | "plv8"
                | "plrust"
        ) || self
            .local
            .languages
            .keys()
            .any(|lang| lang.eq_ignore_ascii_case(&language));
        if !is_known_language {
            return MutationResult::conflict(format!("language '{}' does not exist", language));
        }

        if function.options.iter().any(Self::function_option_unmodeled) {
            self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
        }

        // Ownership by a type is a property of the routine's identity, so a
        // replacement keeps it rather than dropping the fact.
        let (internal_type_owner, existing_owner, existing_dependent_extensions) =
            match self.local.functions.get(&function.id) {
                Some(FunctionOverlay::Present(existing)) => (
                    existing.internal_type_owner.clone(),
                    Some(existing.owner.clone()),
                    existing.dependent_extensions.clone(),
                ),
                _ => {
                    if self.baseline_functions.contains(&function.id) {
                        self.snapshot_baseline_set_rename(
                            crate::_internal::analysis::transaction::BaselineSet::Functions,
                            &function.id,
                            &function.id,
                        );
                        self.baseline_functions.remove(&function.id);
                    }
                    (None, None, std::collections::BTreeSet::new())
                }
            };
        let parameters = Self::routine_parameters(&function.params, function.return_type.as_ref());
        let session_search_path = self.local.search_path_template.join(", ");
        let mut func_state = FunctionState {
            id: function.id.clone(),
            internal_type_owner,
            routine_kind,
            arg_types: parameters
                .iter()
                .filter(|parameter| parameter.mode.is_input())
                .map(|parameter| parameter.ty.clone())
                .collect(),
            arg_type_ids: parameters
                .iter()
                .filter(|parameter| parameter.mode.is_input())
                .map(|parameter| self.resolve_type_reference(&parameter.ty))
                .collect(),
            return_type: Self::render_routine_return_type(function.return_type.as_ref()),
            return_type_id: function.return_type.as_ref().and_then(
                |return_type| match return_type {
                    RetTypeFact::Scalar { ty, .. } => self.resolve_type_reference(ty),
                    RetTypeFact::Table(_) => None,
                },
            ),
            returns_set: Self::routine_declares_setof(function.return_type.as_ref()),
            parameters,
            default_count: Self::routine_default_count(
                &function.params,
                function.return_type.as_ref(),
            ),
            volatility,
            language,
            security,
            aggregate: None,
            owner: existing_owner.unwrap_or_else(|| {
                self.local
                    .current_role_known
                    .then(|| ObjectId::new("", &self.local.current_role))
            }),
            dependent_extensions: existing_dependent_extensions,
            support_function: support_functions.last().cloned(),
            config: Vec::new(),
        };
        func_state.apply_config_options(&function.options, &session_search_path);
        self.local
            .functions
            .insert(function.id.clone(), FunctionOverlay::Present(func_state));
        self.record_routine_body_dependencies(&function.id, &function.body_dependencies);
        for support_id in support_functions {
            self.local.graph.add_edge(DependencyEdge::new(
                function.id.clone(),
                support_id,
                DependencyKind::RoutineUsesRoutine {
                    unresolved_name: None,
                },
            ));
        }
        MutationResult::Applied
    }

    /// Checks whether any event trigger, access method, foreign-data wrapper, or operator
    /// depends on `id`, returning a `RESTRICT` conflict if so.
    pub(super) fn check_routine_extensibility_dependents(
        &self,
        id: &ObjectId,
        kind_label: &str,
    ) -> Option<MutationResult> {
        if let Some(et) = self
            .local
            .event_triggers
            .values()
            .find(|et| et.function_id == *id)
        {
            return Some(MutationResult::conflict(format!(
                "cannot drop {kind_label} {id} because event trigger {} depends on it; use CASCADE",
                et.name
            )));
        }
        if let Some(am) = self
            .local
            .access_methods
            .values()
            .find(|am| am.handler.as_ref() == Some(id))
        {
            return Some(MutationResult::conflict(format!(
                "cannot drop {kind_label} {id} because access method {} depends on it; use CASCADE",
                am.name
            )));
        }
        if let Some(fdw) = self.local.foreign_data_wrappers.values().find(|fdw| {
            fdw.handler.as_ref() == Some(id)
                || fdw.validator.as_ref() == Some(id)
                || fdw.connection_handler.as_ref() == Some(id)
        }) {
            return Some(MutationResult::conflict(format!(
                "cannot drop {kind_label} {id} because foreign-data wrapper {} depends on it; use CASCADE",
                fdw.name
            )));
        }
        if let Some(op) = self.local.operators.values().find(|op| {
            op.procedure
                .as_ref()
                .is_some_and(|proc_id| Self::operator_procedure_matches(proc_id, id))
        }) {
            return Some(MutationResult::conflict(format!(
                "cannot drop {kind_label} {id} because operator {}.{} depends on it; use CASCADE",
                op.schema, op.name
            )));
        }
        None
    }

    /// Cascade-drops event triggers, access methods, foreign-data wrappers, and operators
    /// that depend on routine `id`.
    pub(super) fn cascade_drop_routine_extensibility_dependents(&mut self, id: &ObjectId) {
        let et_names: Vec<String> = self
            .local
            .event_triggers
            .iter()
            .filter(|(_, et)| &et.function_id == id)
            .map(|(k, _)| k.clone())
            .collect();
        if !et_names.is_empty() {
            self.snapshot_event_triggers();
            for name in et_names {
                self.local.event_triggers.remove(&name);
            }
        }
        let am_names: Vec<String> = self
            .local
            .access_methods
            .iter()
            .filter(|(_, am)| am.handler.as_ref() == Some(id))
            .map(|(k, _)| k.clone())
            .collect();
        for name in am_names {
            self.cascade_drop_access_method(&name);
        }
        let fdw_names: Vec<String> = self
            .local
            .foreign_data_wrappers
            .iter()
            .filter(|(_, fdw)| {
                fdw.handler.as_ref() == Some(id)
                    || fdw.validator.as_ref() == Some(id)
                    || fdw.connection_handler.as_ref() == Some(id)
            })
            .map(|(k, _)| k.clone())
            .collect();
        for name in fdw_names {
            self.cascade_drop_foreign_data_wrapper(&name);
        }
        let op_keys: Vec<(String, String, Option<String>, Option<String>)> = self
            .local
            .operators
            .iter()
            .filter(|(_, op)| {
                op.procedure
                    .as_ref()
                    .is_some_and(|proc_id| Self::operator_procedure_matches(proc_id, id))
            })
            .map(|(k, _)| k.clone())
            .collect();
        if !op_keys.is_empty() {
            for key in op_keys {
                let dep_views: Vec<ObjectId> = self
                    .local
                    .view_operator_deps
                    .iter()
                    .filter(|(_, ops)| ops.contains(&key))
                    .map(|(view_id, _)| view_id.clone())
                    .collect();
                for view_id in dep_views {
                    self.cascade_drop_relation_and_dependents(&view_id);
                }
                self.snapshot_view_operator_deps();
                for ops in self.local.view_operator_deps.values_mut() {
                    ops.retain(|op| op != &key);
                }
                self.local
                    .view_operator_deps
                    .retain(|_, ops| !ops.is_empty());
                self.snapshot_operators();
                self.local.operators.remove(&key);
            }
        }
    }

    /// Drops a pre-resolved list of routine `ObjectId`s (used by `DROP OWNED` and `DROP LANGUAGE CASCADE`),
    /// enforcing dependent checks under `RESTRICT` and full cascades under `CASCADE`.
    pub(super) fn drop_routine_ids(&mut self, ids: &[ObjectId], cascade: bool) -> MutationResult {
        use crate::_internal::analysis::facts::FunctionSigFact;
        use crate::_internal::analysis::mutations::DropRoutineMutation;
        use crate::_internal::ast::identifiers::{Ident, QualifiedName};

        let mut signatures = Vec::new();
        for id in ids {
            if !matches!(
                self.local.functions.get(id),
                Some(FunctionOverlay::Present(_))
            ) {
                continue;
            }
            let Some((raw_name, rest)) = id.name.split_once('(') else {
                continue;
            };
            let params_str = rest.strip_suffix(')').unwrap_or(rest);
            let params = if params_str.is_empty() {
                Vec::new()
            } else {
                super::apply_relation::split_top_level(params_str, ',')
                    .into_iter()
                    .map(str::to_string)
                    .collect()
            };
            signatures.push(FunctionSigFact {
                name: QualifiedName::new(
                    Some(Ident::new(&id.schema, true)),
                    Ident::new(raw_name, true),
                ),
                params,
            });
        }
        if signatures.is_empty() {
            return MutationResult::NoOp;
        }
        self.apply_drop_routine(&DropRoutineMutation {
            signatures,
            if_exists: true,
            cascade,
        })
    }

    /// Apply ALTER FUNCTION changes while keeping the routine's identity.
    pub(super) fn apply_alter_function(
        &mut self,
        function: &AlterFunctionMutation,
    ) -> MutationResult {
        if let Some(bare) = function.id.name.strip_suffix("(\0ambiguous)") {
            return MutationResult::conflict(format!(
                "function name \"{}.{}\" is not unique",
                function.id.schema, bare
            ));
        }
        match self.routine_lookup(&function.id, |kind| {
            matches!(
                kind,
                RoutineKind::Function | RoutineKind::Window | RoutineKind::Aggregate
            )
        }) {
            RoutineLookup::Present => {}
            RoutineLookup::WrongKind => {
                return MutationResult::conflict(format!("'{}' is not a function", function.id));
            }
            RoutineLookup::Tombstone | RoutineLookup::AuthoritativelyAbsent => {
                return MutationResult::conflict(format!(
                    "function '{}' does not exist",
                    function.id
                ));
            }
            RoutineLookup::Unknown if function.id.schema == "pg_catalog" => {
                self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
            }
            RoutineLookup::Unknown => {
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
        }

        match &function.action {
            AlterFunctionAction::OptionsChange(options) => {
                if self
                    .existing_routine(&function.id)
                    .is_some_and(|existing| existing.routine_kind == RoutineKind::Aggregate)
                {
                    return MutationResult::conflict(format!(
                        "'{}' is an aggregate function",
                        function.id
                    ));
                }
                let returns_set = match self.existing_routine(&function.id) {
                    Some(existing) => existing.returns_set,
                    None if function.id.schema == "pg_catalog" => {
                        let (_, bare) = DependencyGraph::split_routine_signature(&function.id);
                        crate::_internal::model::builtin_routine::is_builtin_pg_catalog_srf_routine(
                            bare,
                        )
                    }
                    None => true,
                };
                let support_functions =
                    match self.validate_routine_options(false, returns_set, options) {
                        Ok(support) => support,
                        Err(result) => return result,
                    };
                self.snapshot_function(&function.id);
                let session_search_path = self.local.search_path_template.join(", ");
                if let Some(FunctionOverlay::Present(existing)) =
                    self.local.functions.get_mut(&function.id)
                {
                    for option in options {
                        match option {
                            FuncOptionFact::Volatility(volatility) => {
                                existing.volatility = match volatility {
                                    VolatilityKind::Volatile => Volatility::Volatile,
                                    VolatilityKind::Stable => Volatility::Stable,
                                    VolatilityKind::Immutable => Volatility::Immutable,
                                };
                            }
                            FuncOptionFact::Language(language) => {
                                existing.language = language.clone();
                            }
                            FuncOptionFact::Security(security) => {
                                existing.security = match security {
                                    SecurityKind::Invoker => SecurityMode::Invoker,
                                    SecurityKind::Definer => SecurityMode::Definer,
                                };
                            }
                            _ => {}
                        }
                    }
                    existing.apply_config_options(options, &session_search_path);
                }
                if options
                    .iter()
                    .any(|o| matches!(o, FuncOptionFact::Support(_)))
                {
                    let old_support = self.local.functions.get_mut(&function.id).and_then(
                        |overlay| match overlay {
                            FunctionOverlay::Present(existing) => {
                                let prev = existing.support_function.take();
                                existing.support_function = support_functions.last().cloned();
                                prev
                            }
                            _ => None,
                        },
                    );
                    self.snapshot_graph_full();
                    if let Some(prev_id) = old_support {
                        self.local.graph.retain_edges(|edge| {
                            !(edge.dependent == function.id
                                && edge.referenced == prev_id
                                && matches!(edge.kind, DependencyKind::RoutineUsesRoutine { .. }))
                        });
                    }
                    for support_id in support_functions {
                        self.local.graph.add_edge(DependencyEdge::new(
                            function.id.clone(),
                            support_id,
                            DependencyKind::RoutineUsesRoutine {
                                unresolved_name: None,
                            },
                        ));
                    }
                }
                if options.iter().any(Self::function_option_unmodeled) {
                    self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
                }
            }
            AlterFunctionAction::Rename { to, .. } => {
                let signature = self
                    .existing_routine(&function.id)
                    .map(|st| format!("({})", st.signature_arg_identities().join(",")))
                    .unwrap_or_else(|| {
                        let (_, bare) = DependencyGraph::split_routine_signature(&function.id);
                        function
                            .id
                            .name
                            .strip_prefix(bare)
                            .unwrap_or("")
                            .to_string()
                    });
                let new_id = ObjectId::new(function.id.schema.clone(), format!("{to}{signature}"));
                if let Err(result) = self.validate_function_move(&function.id, &new_id) {
                    return result;
                }
                self.move_function(&function.id, &new_id);
            }
            AlterFunctionAction::SchemaChange { new_schema } => {
                let new_id = ObjectId::new(new_schema.clone(), function.id.name.clone());
                if let Err(result) = self.validate_function_move(&function.id, &new_id) {
                    return result;
                }
                self.move_function(&function.id, &new_id);
            }
            AlterFunctionAction::OwnerChange(owner) => {
                return self.apply_routine_owner_change(&function.id, owner);
            }
            AlterFunctionAction::DependsOnExtension { extension } => {
                return self.apply_routine_depends_on_extension(&function.id, extension, false);
            }
            AlterFunctionAction::NoDependsOnExtension { extension } => {
                return self.apply_routine_depends_on_extension(&function.id, extension, true);
            }
        }
        MutationResult::Applied
    }

    /// Present routines that share a written qualified name.
    pub(crate) fn routine_overloads_under(
        &self,
        name: &ObjectId,
    ) -> impl Iterator<Item = &ObjectId> {
        self.routine_overloads_under_matching(name, |_| true)
    }

    pub(crate) fn routine_overloads_under_matching(
        &self,
        name: &ObjectId,
        expected: fn(RoutineKind) -> bool,
    ) -> impl Iterator<Item = &ObjectId> {
        self.local
            .functions
            .iter()
            .filter_map(move |(id, overlay)| match overlay {
                FunctionOverlay::Present(state)
                    if expected(state.routine_kind)
                        && id.schema == name.schema
                        && state.bare_name() == name.name =>
                {
                    Some(id)
                }
                _ => None,
            })
    }

    pub(super) fn types_requiring_routine(
        &self,
        routine: &ObjectId,
    ) -> Vec<(ObjectId, &'static str)> {
        self.local
            .types
            .iter()
            .filter_map(|(id, overlay)| {
                if self.co_dropped_objects.contains(id) {
                    return None;
                }
                let TypeOverlay::Present(state) = overlay else {
                    return None;
                };
                match &state.kind {
                    TypeKind::Range {
                        canonical_id,
                        subtype_diff_id,
                        ..
                    } => (canonical_id == &Some(routine.clone())
                        || subtype_diff_id == &Some(routine.clone()))
                        .then(|| (id.clone(), "range type")),
                    TypeKind::Base { options, .. }
                        if self.base_type_option_references_routine(options, routine) =>
                    {
                        Some((id.clone(), "base type"))
                    }
                    _ => None,
                }
            })
            .collect()
    }

    fn function_call_arity_range<'a>(
        &self,
        fn_id: &'a ObjectId,
    ) -> (&'a str, Option<(usize, Option<usize>)>) {
        if let Some(FunctionOverlay::Present(fn_state)) = self.local.functions.get(fn_id) {
            let max_args = fn_state.arg_types.len();
            let has_variadic = fn_state
                .parameters
                .iter()
                .any(|p| p.mode == crate::_internal::model::function::ParameterMode::Variadic);
            let min_args = max_args.saturating_sub(fn_state.default_count as usize);
            let bare = fn_id
                .name
                .split_once('(')
                .map(|(n, _)| n)
                .unwrap_or(fn_id.name.as_str());
            return (
                bare,
                Some((min_args, if has_variadic { None } else { Some(max_args) })),
            );
        }
        if let Some((name, rest)) = fn_id.name.split_once('(') {
            let params = rest.strip_suffix(')').unwrap_or(rest).trim();
            let arity = if params.is_empty() {
                0
            } else {
                let mut count = 1usize;
                let mut depth = 0usize;
                for ch in params.chars() {
                    match ch {
                        '(' => depth += 1,
                        ')' => depth = depth.saturating_sub(1),
                        ',' if depth == 0 => count += 1,
                        _ => {}
                    }
                }
                count
            };
            (name, Some((arity, Some(arity))))
        } else {
            (fn_id.name.as_str(), None)
        }
    }

    /// Returns the first active index whose expression key or predicate invokes `fn_id`.
    pub(crate) fn index_depending_on_function(&self, fn_id: &ObjectId) -> Option<ObjectId> {
        self.index_depending_on_function_checked(fn_id)
            .map(|(id, _)| id)
    }

    /// Returns `(index_id, is_ambiguous_overload)` for the first active index whose
    /// expression key or predicate invokes `fn_id`.
    pub(crate) fn index_depending_on_function_checked(
        &self,
        fn_id: &ObjectId,
    ) -> Option<(ObjectId, bool)> {
        use crate::_internal::model::index::{IndexKeyKind, IndexPredicate};
        let (bare_fn, arity_range) = self.function_call_arity_range(fn_id);
        let idx_id = self.local.graph.edges().iter().find_map(|e| {
            if !self.dependency_edge_is_current(e) {
                return None;
            }
            if let DependencyKind::IndexOnRelation { definition, .. } = &e.kind {
                let in_keys = definition.keys.iter().any(|k| match &k.kind {
                    IndexKeyKind::Expression(Some(expr))
                    | IndexKeyKind::CatalogExpression(expr) => {
                        expr.calls_function_with_arity(&fn_id.schema, bare_fn, arity_range)
                    }
                    _ => false,
                });
                let in_pred = match &definition.predicate {
                    IndexPredicate::Parsed(expr) | IndexPredicate::Catalog(expr) => {
                        expr.calls_function_with_arity(&fn_id.schema, bare_fn, arity_range)
                    }
                    _ => false,
                };
                if in_keys || in_pred {
                    return Some(e.dependent.clone());
                }
            }
            None
        })?;
        // Check if another active overload with the same schema and bare name also
        // accepts calls in an overlapping arity range; if so, the expression-level
        // dependency cannot be attributed solely to `fn_id` without argument types.
        let ambiguous = self.local.functions.iter().any(|(other_id, overlay)| {
            if other_id == fn_id
                || other_id.schema != fn_id.schema
                || !matches!(overlay, FunctionOverlay::Present(_))
            {
                return false;
            }
            let (other_bare, other_range) = self.function_call_arity_range(other_id);
            if other_bare != bare_fn {
                return false;
            }
            match (arity_range, other_range) {
                (Some((min_a, max_a)), Some((min_b, max_b))) => {
                    let a_hi = max_a.unwrap_or(usize::MAX);
                    let b_hi = max_b.unwrap_or(usize::MAX);
                    min_a <= b_hi && min_b <= a_hi
                }
                _ => true,
            }
        });
        Some((idx_id, ambiguous))
    }

    /// Drop routines by identity, honoring dependencies and CASCADE.
    pub(super) fn apply_drop_function(
        &mut self,
        function: &DropFunctionMutation,
    ) -> MutationResult {
        // PostgreSQL resolves every target before applying a multi-target
        // DROP.  Preflight the complete set first so an unknown or invalid
        // later signature cannot leave an earlier function dropped in the
        // simulator when the statement itself would fail.
        let target_ids_in_stmt: HashSet<ObjectId> = function
            .signatures
            .iter()
            .map(|signature| {
                let signature_name = format!(
                    "{}({})",
                    signature.name.name.resolve(),
                    signature.params.join(",")
                );
                let schema = self.resolve_function_schema(&signature.name, &signature_name);
                ObjectId::new(schema, signature_name)
            })
            .collect();
        let mut targets: Vec<DropTarget> = Vec::new();
        let mut cascade_types: Vec<ObjectId> = Vec::new();
        for signature in &function.signatures {
            let signature_name = format!(
                "{}({})",
                signature.name.name.resolve(),
                signature.params.join(",")
            );
            let schema = self.resolve_function_schema(&signature.name, &signature_name);
            let id = ObjectId::new(schema, signature_name);
            if let Some(bare) = id.name.strip_suffix("(\0ambiguous)") {
                return MutationResult::conflict(format!(
                    "function name \"{}.{}\" is not unique",
                    id.schema, bare
                ));
            }
            if let Some(bare) = id.name.strip_suffix("(\0not_found)") {
                if function.if_exists {
                    continue;
                }
                return MutationResult::conflict(format!(
                    "could not find a function named \"{}.{}\"",
                    id.schema, bare
                ));
            }
            if let Some(result) = self.extension_member_drop_conflict(
                crate::_internal::model::extension::ExtensionMemberKind::Routine,
                &id,
                "function",
            ) {
                return result;
            }
            match self.routine_lookup(&id, |kind| {
                matches!(kind, RoutineKind::Function | RoutineKind::Window)
            }) {
                RoutineLookup::WrongKind => {
                    return MutationResult::conflict(format!("function '{}' does not exist", id));
                }
                RoutineLookup::Tombstone if function.if_exists => {}
                RoutineLookup::Tombstone => {
                    return MutationResult::conflict(format!("function '{}' does not exist", id));
                }
                RoutineLookup::AuthoritativelyAbsent if !function.if_exists => {
                    return MutationResult::conflict(format!("function '{}' does not exist", id));
                }
                RoutineLookup::Unknown if id.schema == "pg_catalog" => {
                    return MutationResult::conflict(format!(
                        "cannot drop function {} because it is required by the database system",
                        id.name
                    ));
                }
                RoutineLookup::Unknown => {
                    return self.unresolved(EvidenceCode::UnknownObjectState);
                }
                RoutineLookup::Present => {
                    // PostgreSQL created this routine as an internal part of a
                    // type (a range constructor) and refuses to drop it while
                    // that type exists.
                    if !function.cascade
                        && let Some(idx_id) = self.index_depending_on_function(&id)
                    {
                        return MutationResult::conflict(format!(
                            "cannot drop function '{}' because index '{}' depends on it; use CASCADE",
                            id, idx_id
                        ));
                    }
                    if let Some(owner) = self.routine_internal_type_owner(&id)
                        && self.type_is_present(owner)
                        && !self.co_dropped_objects.contains(owner)
                    {
                        return MutationResult::conflict(format!(
                            "function '{}' cannot be dropped because type '{}' requires it",
                            id, owner
                        ));
                    }
                    let dependent_types = self.types_requiring_routine(&id);
                    if !dependent_types.is_empty() {
                        if !function.cascade {
                            return MutationResult::conflict(format!(
                                "function '{}' is required by {} '{}'; use CASCADE",
                                id, dependent_types[0].1, dependent_types[0].0
                            ));
                        }
                        cascade_types
                            .extend(dependent_types.into_iter().map(|(type_id, _)| type_id));
                    }
                    let dependent_triggers: Vec<(ObjectId, ObjectId)> = self
                        .local
                        .graph
                        .edges()
                        .iter()
                        .filter_map(|edge| {
                            let DependencyKind::TriggerOnTable { function_id, .. } = &edge.kind
                            else {
                                return None;
                            };
                            // A DROP EXTENSION removes member triggers together
                            // with the function, so they are not external here.
                            (function_id == &id
                                && !self.co_dropped_objects.contains(&edge.dependent))
                            .then(|| (edge.dependent.clone(), edge.referenced.clone()))
                        })
                        .collect();
                    if !dependent_triggers.is_empty() && !function.cascade {
                        return MutationResult::conflict(format!(
                            "function '{}' still has dependent triggers; use CASCADE",
                            id
                        ));
                    }
                    // PostgreSQL refuses the drop because a view depends on the
                    // routine, reporting `view ... depends on function`.
                    let dependent_views: Vec<(ObjectId, Option<ObjectId>)> = self
                        .local
                        .graph
                        .views_for_function(&id)
                        .into_iter()
                        .filter_map(|edge| {
                            let DependencyKind::ViewUsesRoutine { unresolved_name } = &edge.kind
                            else {
                                return None;
                            };
                            (!self.co_dropped_objects.contains(&edge.dependent))
                                .then(|| (edge.dependent.clone(), unresolved_name.clone()))
                        })
                        .collect();
                    if !dependent_views.is_empty() && !function.cascade {
                        // A reference that never resolved names the routine
                        // only; only when another overload shares the name is
                        // it undecidable which one the view calls.
                        let definite = dependent_views.iter().find(|(_, unresolved_name)| {
                            unresolved_name
                                .as_ref()
                                .is_none_or(|name| self.routine_overloads_under(name).count() <= 1)
                        });
                        if let Some((view, _)) = definite {
                            return MutationResult::conflict(format!(
                                "function '{}' is required by view '{}'; use CASCADE",
                                id, view
                            ));
                        }
                        return self.unresolved(EvidenceCode::UnresolvedReference);
                    }
                    let dependent_routines: Vec<ObjectId> = self
                        .local
                        .graph
                        .routines_for_function(&id)
                        .into_iter()
                        .filter(|edge| {
                            !self.co_dropped_objects.contains(&edge.dependent)
                                && !target_ids_in_stmt.contains(&edge.dependent)
                                && matches!(
                                    self.local.functions.get(&edge.dependent),
                                    Some(FunctionOverlay::Present(_))
                                )
                        })
                        .map(|edge| edge.dependent.clone())
                        .collect();
                    if !dependent_routines.is_empty() && !function.cascade {
                        return MutationResult::conflict(format!(
                            "function '{}' is required by routine '{}'; use CASCADE",
                            id, dependent_routines[0]
                        ));
                    }
                    let dependent_casts: Vec<(String, String)> = self
                        .local
                        .casts
                        .casts_using_function(&id)
                        .into_iter()
                        .filter(|(src, dst)| {
                            !self
                                .co_dropped_objects
                                .contains(&ObjectId::new("", format!("{src}->{dst}")))
                        })
                        .collect();
                    if !dependent_casts.is_empty() && !function.cascade {
                        return MutationResult::conflict(format!(
                            "cannot drop function {} because cast from {} to {} requires it; use CASCADE",
                            id, dependent_casts[0].0, dependent_casts[0].1
                        ));
                    }
                    let dependent_stats: Vec<ObjectId> = self
                        .local
                        .graph
                        .statistics_for_function(&id)
                        .into_iter()
                        .filter(|edge| {
                            !self.co_dropped_objects.contains(&edge.dependent)
                                && self.extended_statistics_is_present(&edge.dependent)
                        })
                        .map(|edge| edge.dependent.clone())
                        .collect();
                    if !dependent_stats.is_empty() && !function.cascade {
                        return MutationResult::conflict(format!(
                            "cannot drop function {} because statistics object {} requires it; use CASCADE",
                            id, dependent_stats[0]
                        ));
                    }
                    let dependent_col_defaults: Vec<(ObjectId, String)> = self
                        .local
                        .graph
                        .column_defaults_for_function(&id)
                        .into_iter()
                        .filter_map(|edge| {
                            let DependencyKind::ColumnDefaultOnRoutine { column, .. } = &edge.kind
                            else {
                                return None;
                            };
                            let table_id = self.local.graph.resolve_rename(&edge.dependent).clone();
                            if self.co_dropped_objects.contains(&table_id) {
                                return None;
                            }
                            let has_default = match self.local.relations.get(&table_id) {
                                Some(super::RelationOverlay::Present(rel)) => {
                                    rel.columns.iter().any(|c| {
                                        c.name == *column
                                            && (c.default.is_some()
                                                || c.default_expr_text.is_some())
                                    })
                                }
                                _ => false,
                            };
                            has_default.then_some((table_id, column.clone()))
                        })
                        .collect();
                    if !dependent_col_defaults.is_empty() && !function.cascade {
                        return MutationResult::conflict(format!(
                            "cannot drop function {} because default value for column {} of table {} depends on it; use CASCADE",
                            id, dependent_col_defaults[0].1, dependent_col_defaults[0].0
                        ));
                    }
                    if !function.cascade
                        && let Some(conflict) =
                            self.check_routine_extensibility_dependents(&id, "function")
                    {
                        return conflict;
                    }
                    if !targets.iter().any(|(existing, _, _)| existing == &id) {
                        targets.push((id, dependent_triggers, dependent_views));
                    }
                }
                RoutineLookup::AuthoritativelyAbsent => {}
            }
        }

        if targets.is_empty() {
            return MutationResult::NoOp;
        }

        if self.baseline_is_available()
            && (!self.local.casts.has_full_cast_coverage()
                || !self.baseline_routine_dependencies_complete)
        {
            self.taint(
                EvidenceCode::CatalogCoverageIncomplete,
                EvidenceScope::Chain,
            );
        }

        if targets.iter().any(|(id, _, _)| {
            self.baseline_scoped_family_object(
                id,
                crate::_internal::db::cache::CatalogFamily::Routines,
            )
        }) {
            return self.unresolved(EvidenceCode::CatalogCoverageIncomplete);
        }

        let any_applied = !targets.is_empty();
        let dropped_ids: HashSet<ObjectId> = targets.iter().map(|(id, _, _)| id.clone()).collect();
        let mut surviving_reference = false;
        for (id, dependent_triggers, dependent_views) in &targets {
            if function.cascade {
                self.cascade_drop_routine_extensibility_dependents(id);
                if self.apply_routine_cascade_drop(
                    id,
                    dependent_triggers,
                    dependent_views,
                    &dropped_ids,
                ) {
                    surviving_reference = true;
                }
            } else {
                self.drop_routine_with_edges(id);
            }
        }
        if !cascade_types.is_empty() {
            cascade_types.sort();
            cascade_types.dedup();
            if !self.apply_type_cascade(&cascade_types) {
                self.taint(
                    EvidenceCode::CatalogCoverageIncomplete,
                    EvidenceScope::Chain,
                );
            }
        }
        if surviving_reference {
            self.taint(EvidenceCode::UnresolvedReference, EvidenceScope::Chain);
        }
        if any_applied {
            MutationResult::Applied
        } else {
            MutationResult::NoOp
        }
    }

    fn operator_procedure_matches(proc_id: &ObjectId, fn_id: &ObjectId) -> bool {
        if proc_id == fn_id {
            return true;
        }
        proc_id.schema == fn_id.schema
            && proc_id.name.replace(", ", ",") == fn_id.name.replace(", ", ",")
    }

    fn validate_variadic_parameters(
        &self,
        params: &[crate::_internal::analysis::facts::ParamFact],
    ) -> Option<MutationResult> {
        for param in params {
            if param.mode != crate::_internal::analysis::facts::ParamModeFact::Variadic {
                continue;
            }
            let normalized =
                crate::_internal::analysis::resolver::Resolver::normalize_function_arg_type(
                    &param.ty,
                    self.builtin_types(),
                )
                .render();
            let low = normalized.trim().to_ascii_lowercase();
            let is_array = low.ends_with("[]")
                || matches!(low.as_str(), "any" | "anyarray" | "anycompatiblearray")
                || self.type_resolves_to_array_domain(&param.ty);
            if !is_array {
                return Some(MutationResult::conflict(
                    "VARIADIC parameter must be an array".to_string(),
                ));
            }
        }
        None
    }

    fn type_resolves_to_array_domain(&self, raw_type: &str) -> bool {
        let trimmed = raw_type.trim();
        let (schema_opt, name) = match trimmed.rsplit_once('.') {
            Some((s, n)) => (Some(s.trim().trim_matches('"')), n.trim().trim_matches('"')),
            None => (None, trimmed.trim_matches('"')),
        };
        self.local.types.iter().any(|(id, overlay)| {
            let crate::_internal::model::types::TypeOverlay::Present(ty) = overlay else {
                return false;
            };
            if id.name != name || schema_opt.is_some_and(|s| id.schema != s) {
                return false;
            }
            matches!(
                &ty.kind,
                crate::_internal::model::types::TypeKind::Domain { base_type, .. }
                    if base_type.trim().ends_with("[]")
            )
        })
    }

    /// Create or replace a procedure, recording its parameter identity and attributes.
    pub(super) fn apply_create_procedure(
        &mut self,
        procedure: &CreateProcedureMutation,
    ) -> MutationResult {
        if let Some(conflict) = Self::validate_input_parameter_default_order(&procedure.params) {
            return conflict;
        }
        if let Some(conflict) = self.validate_variadic_parameters(&procedure.params) {
            return conflict;
        }
        if let Err(result) = self.ensure_creation_target(&procedure.id) {
            return result;
        }
        match self.routine_lookup(&procedure.id, |kind| kind == RoutineKind::Procedure) {
            RoutineLookup::Present if procedure.or_replace => {}
            RoutineLookup::Present | RoutineLookup::WrongKind => {
                return MutationResult::conflict(format!(
                    "routine '{}' already exists",
                    procedure.id
                ));
            }
            RoutineLookup::Unknown => {
                self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
            }
            RoutineLookup::Tombstone | RoutineLookup::AuthoritativelyAbsent => {}
        }
        if procedure.or_replace
            && let Some(existing) = self.existing_routine(&procedure.id)
            && let Err(result) =
                self.check_routine_replacement(&existing, &procedure.id, &procedure.params, None)
        {
            return result;
        }
        if let Err(result) = self.validate_routine_options(true, false, &procedure.options) {
            return result;
        }
        let check_body = !procedure
            .options
            .iter()
            .any(|opt| matches!(opt, FuncOptionFact::As { .. }))
            || self.effective_routine_check_function_bodies(&procedure.options);
        if check_body
            && let Err(result) = self.validate_routine_body(
                true,
                &procedure.params,
                None,
                &procedure.validation_dependencies,
            )
        {
            return result;
        }
        self.snapshot_function(&procedure.id);
        self.snapshot_generation_counter();
        self.local.generation_counter += 1;

        let volatility = procedure
            .options
            .iter()
            .find_map(|option| match option {
                FuncOptionFact::Volatility(volatility) => Some(match volatility {
                    VolatilityKind::Volatile => Volatility::Volatile,
                    VolatilityKind::Stable => Volatility::Stable,
                    VolatilityKind::Immutable => Volatility::Immutable,
                }),
                _ => None,
            })
            .unwrap_or(Volatility::Volatile);
        let security = procedure
            .options
            .iter()
            .find_map(|option| match option {
                FuncOptionFact::Security(security) => Some(match security {
                    SecurityKind::Invoker => SecurityMode::Invoker,
                    SecurityKind::Definer => SecurityMode::Definer,
                }),
                _ => None,
            })
            .unwrap_or(SecurityMode::Invoker);
        let language = procedure
            .options
            .iter()
            .find_map(|option| match option {
                FuncOptionFact::Language(language) => Some(language.clone()),
                _ => None,
            })
            .unwrap_or_else(|| "sql".to_string());
        if procedure
            .options
            .iter()
            .any(Self::function_option_unmodeled)
        {
            // Procedures share the catalog fields modeled by FunctionState,
            // but their AS body and other function options are not retained.
            // Preserve the useful attributes while making the uncertainty
            // visible to downstream verdicts.
            self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
        }

        if !matches!(
            self.local.functions.get(&procedure.id),
            Some(FunctionOverlay::Present(_))
        ) && self.baseline_functions.contains(&procedure.id)
        {
            self.snapshot_baseline_set_rename(
                crate::_internal::analysis::transaction::BaselineSet::Functions,
                &procedure.id,
                &procedure.id,
            );
            self.baseline_functions.remove(&procedure.id);
        }
        let procedure_parameters = Self::routine_parameters(&procedure.params, None);
        let procedure_declares_outputs = procedure_parameters
            .iter()
            .any(|parameter| parameter.mode.is_output());
        let session_search_path = self.local.search_path_template.join(", ");
        let mut proc_state = FunctionState {
            id: procedure.id.clone(),
            // PostgreSQL only auto-creates range constructors, never a
            // procedure or aggregate, so neither can be type-owned.
            internal_type_owner: None,
            routine_kind: RoutineKind::Procedure,
            arg_types: procedure_parameters
                .iter()
                .filter(|parameter| parameter.mode.is_input())
                .map(|parameter| parameter.ty.clone())
                .collect(),
            arg_type_ids: procedure_parameters
                .iter()
                .filter(|parameter| parameter.mode.is_input())
                .map(|parameter| self.resolve_type_reference(&parameter.ty))
                .collect(),
            // `prorettype` is `void` unless the procedure declares output
            // parameters, which PostgreSQL records as `record`.
            return_type: if procedure_declares_outputs {
                "record"
            } else {
                "void"
            }
            .to_string(),
            return_type_id: None,
            returns_set: false,
            parameters: procedure_parameters,
            default_count: Self::routine_default_count(&procedure.params, None),
            volatility,
            language,
            security,
            aggregate: None,
            owner: self
                .local
                .functions
                .get(&procedure.id)
                .and_then(|overlay| match overlay {
                    FunctionOverlay::Present(existing) => Some(existing.owner.clone()),
                    FunctionOverlay::Dropped => None,
                })
                .unwrap_or_else(|| {
                    self.local
                        .current_role_known
                        .then(|| ObjectId::new("", &self.local.current_role))
                }),
            dependent_extensions: self
                .local
                .functions
                .get(&procedure.id)
                .and_then(|overlay| match overlay {
                    FunctionOverlay::Present(existing) => {
                        Some(existing.dependent_extensions.clone())
                    }
                    FunctionOverlay::Dropped => None,
                })
                .unwrap_or_default(),
            support_function: None,
            config: Vec::new(),
        };
        proc_state.apply_config_options(&procedure.options, &session_search_path);
        self.local
            .functions
            .insert(procedure.id.clone(), FunctionOverlay::Present(proc_state));
        self.record_routine_body_dependencies(&procedure.id, &procedure.body_dependencies);
        MutationResult::Applied
    }

    /// Validates and applies `ALTER PROCEDURE` (rename, owner, schema, extension dependency, or option changes).
    pub(super) fn apply_alter_procedure(
        &mut self,
        procedure: &AlterProcedureMutation,
    ) -> MutationResult {
        if let Some(bare) = procedure.id.name.strip_suffix("(\0ambiguous)") {
            return MutationResult::conflict(format!(
                "procedure name \"{}.{}\" is not unique",
                procedure.id.schema, bare
            ));
        }
        if let Some(bare) = procedure.id.name.strip_suffix("(\0not_found)") {
            return MutationResult::conflict(format!(
                "could not find a procedure named \"{}.{}\"",
                procedure.id.schema, bare
            ));
        }
        match self.routine_lookup(&procedure.id, |kind| kind == RoutineKind::Procedure) {
            RoutineLookup::Present => {}
            RoutineLookup::WrongKind => {
                return MutationResult::conflict(format!("'{}' is not a procedure", procedure.id));
            }
            RoutineLookup::Tombstone | RoutineLookup::AuthoritativelyAbsent => {
                return MutationResult::conflict(format!(
                    "procedure '{}' does not exist",
                    procedure.id
                ));
            }
            RoutineLookup::Unknown => {
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
        }

        match &procedure.action {
            AlterFunctionAction::Rename { to, .. } => {
                let signature = self
                    .existing_routine(&procedure.id)
                    .map(|st| format!("({})", st.signature_arg_identities().join(",")))
                    .unwrap_or_else(|| {
                        let (_, bare) = DependencyGraph::split_routine_signature(&procedure.id);
                        procedure
                            .id
                            .name
                            .strip_prefix(bare)
                            .unwrap_or("")
                            .to_string()
                    });
                let new_id = ObjectId::new(procedure.id.schema.clone(), format!("{to}{signature}"));
                if let Err(result) = self.validate_function_move(&procedure.id, &new_id) {
                    return result;
                }
                self.move_function(&procedure.id, &new_id);
            }
            AlterFunctionAction::SchemaChange { new_schema } => {
                let new_id = ObjectId::new(new_schema.clone(), procedure.id.name.clone());
                if let Err(result) = self.validate_function_move(&procedure.id, &new_id) {
                    return result;
                }
                self.move_function(&procedure.id, &new_id);
            }
            AlterFunctionAction::OptionsChange(options) => {
                if let Err(result) = self.validate_routine_options(true, false, options) {
                    return result;
                }
                self.snapshot_function(&procedure.id);
                let session_search_path = self.local.search_path_template.join(", ");
                if let Some(FunctionOverlay::Present(existing)) =
                    self.local.functions.get_mut(&procedure.id)
                {
                    for option in options {
                        match option {
                            FuncOptionFact::Security(security) => {
                                existing.security = match security {
                                    SecurityKind::Invoker => SecurityMode::Invoker,
                                    SecurityKind::Definer => SecurityMode::Definer,
                                };
                            }
                            FuncOptionFact::Language(language) => {
                                existing.language = language.clone();
                            }
                            _ => {}
                        }
                    }
                    existing.apply_config_options(options, &session_search_path);
                }
                if options.iter().any(Self::function_option_unmodeled) {
                    self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
                }
            }
            AlterFunctionAction::OwnerChange(owner) => {
                return self.apply_routine_owner_change(&procedure.id, owner);
            }
            AlterFunctionAction::DependsOnExtension { extension } => {
                return self.apply_routine_depends_on_extension(&procedure.id, extension, false);
            }
            AlterFunctionAction::NoDependsOnExtension { extension } => {
                return self.apply_routine_depends_on_extension(&procedure.id, extension, true);
            }
        }
        MutationResult::Applied
    }

    /// Validates and applies `DROP PROCEDURE`, enforcing `RESTRICT` vs. `CASCADE` across dependent routines.
    pub(super) fn apply_drop_procedure(
        &mut self,
        procedure: &DropProcedureMutation,
    ) -> MutationResult {
        let mut targets = Vec::new();
        for signature in &procedure.signatures {
            let signature_name = format!(
                "{}({})",
                signature.name.name.resolve(),
                signature.params.join(",")
            );
            let schema = self.resolve_function_schema(&signature.name, &signature_name);
            let id = ObjectId::new(schema, signature_name);
            if let Some(bare) = id.name.strip_suffix("(\0ambiguous)") {
                return MutationResult::conflict(format!(
                    "procedure name \"{}.{}\" is not unique",
                    id.schema, bare
                ));
            }
            if let Some(bare) = id.name.strip_suffix("(\0not_found)") {
                if procedure.if_exists {
                    continue;
                }
                return MutationResult::conflict(format!(
                    "could not find a procedure named \"{}.{}\"",
                    id.schema, bare
                ));
            }
            if let Some(result) = self.extension_member_drop_conflict(
                crate::_internal::model::extension::ExtensionMemberKind::Routine,
                &id,
                "procedure",
            ) {
                return result;
            }
            match self.routine_lookup(&id, |kind| kind == RoutineKind::Procedure) {
                RoutineLookup::Present => {
                    if !targets.contains(&id) {
                        targets.push(id);
                    }
                }
                RoutineLookup::WrongKind => {
                    return MutationResult::conflict(format!("procedure '{}' does not exist", id));
                }
                RoutineLookup::Tombstone if procedure.if_exists => {}
                RoutineLookup::Tombstone => {
                    return MutationResult::conflict(format!("procedure '{}' does not exist", id));
                }
                RoutineLookup::AuthoritativelyAbsent if !procedure.if_exists => {
                    return MutationResult::conflict(format!("procedure '{}' does not exist", id));
                }
                RoutineLookup::Unknown => {
                    return self.unresolved(EvidenceCode::UnknownObjectState);
                }
                RoutineLookup::AuthoritativelyAbsent => {}
            }
        }
        if self.baseline_is_available() && !self.baseline_routine_dependencies_complete {
            self.taint(
                EvidenceCode::CatalogCoverageIncomplete,
                EvidenceScope::Chain,
            );
        }
        if targets.iter().any(|id| {
            self.baseline_scoped_family_object(
                id,
                crate::_internal::db::cache::CatalogFamily::Routines,
            )
        }) {
            return self.unresolved(EvidenceCode::CatalogCoverageIncomplete);
        }
        // PostgreSQL records no dependents of a procedure (CALL is not
        // allowed in atomic bodies and string bodies are untracked), so
        // CASCADE behaves like RESTRICT here.
        for id in &targets {
            let dependent_routines: Vec<ObjectId> = self
                .local
                .graph
                .routines_for_function(id)
                .into_iter()
                .filter(|edge| {
                    !self.co_dropped_objects.contains(&edge.dependent)
                        && !targets.contains(&edge.dependent)
                        && matches!(
                            self.local.functions.get(&edge.dependent),
                            Some(FunctionOverlay::Present(_))
                        )
                })
                .map(|edge| edge.dependent.clone())
                .collect();
            if !dependent_routines.is_empty() && !procedure.cascade {
                return MutationResult::conflict(format!(
                    "procedure '{}' is required by routine '{}'; use CASCADE",
                    id, dependent_routines[0]
                ));
            }
        }
        let dropped_ids: HashSet<ObjectId> = targets.iter().cloned().collect();
        for id in &targets {
            if procedure.cascade {
                let _ = self.apply_routine_cascade_drop(id, &[], &[], &dropped_ids);
            } else {
                self.drop_routine_with_edges(id);
            }
        }
        if !targets.is_empty() {
            MutationResult::Applied
        } else {
            MutationResult::NoOp
        }
    }
}

#[path = "apply_routine/aggregate.rs"]
mod aggregate;
