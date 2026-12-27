//! State transitions for aggregates (`CREATE/ALTER/DROP AGGREGATE`), generic `ALTER/DROP ROUTINE`,
//! and routine body validation / cascade drop helpers.

use super::super::{AnalysisState, MutationResult, RelationOverlay};
use crate::_internal::analysis::evidence::{EvidenceCode, EvidenceScope};
use crate::_internal::analysis::facts::{
    AlterFunctionAction, FuncOptionFact, ParamModeFact, RetTypeFact,
};
use crate::_internal::analysis::graph::{DependencyEdge, DependencyKind};
use crate::_internal::analysis::mutations::{
    AlterAggregateMutation, AlterFunctionMutation, AlterProcedureMutation, AlterRoutineMutation,
    CreateAggregateMutation, DropAggregateMutation, DropRoutineMutation,
};
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::model::function::{
    FunctionOverlay, FunctionState, RoutineKind, SecurityMode, Volatility,
};
use crate::_internal::model::trigger::TriggerOverlay;
use crate::_internal::model::types::{TypeKind, TypeOverlay, TypeState};
use std::collections::HashSet;

use super::{DropTarget, RoutineLookup};

impl AnalysisState {
    fn routine_named(&self, name: &str) -> bool {
        self.local.functions.iter().any(|(id, overlay)| {
            matches!(overlay, FunctionOverlay::Present(_))
                && id.name.split('(').next().is_some_and(|bare| bare == name)
        })
    }

    /// Refuse a `CREATE AGGREGATE` attribute whose name resolves to nothing in
    /// the modeled catalog.
    ///
    /// PostgreSQL resolves every support function and the state type before it
    /// records the aggregate, so an attribute that names an object nobody has
    /// is refused there too. Matching on the name alone is sound in one
    /// direction only, which is why a name that *is* present is left to the
    /// evidence rather than treated as proof.
    fn check_aggregate_attribute(
        &mut self,
        attribute: &crate::_internal::analysis::facts::AggregateOptionFact,
    ) -> Option<MutationResult> {
        let key = attribute.name.to_ascii_lowercase();
        if matches!(key.as_str(), "finalfunc_modify" | "mfinalfunc_modify") {
            let val = attribute
                .value
                .trim()
                .trim_matches('\'')
                .trim_matches('"')
                .to_ascii_lowercase();
            if !matches!(val.as_str(), "read_only" | "shareable" | "read_write") {
                return Some(MutationResult::conflict(format!(
                    "parameter \"{}\" must be READ_ONLY, SHAREABLE, or READ_WRITE",
                    attribute.name
                )));
            }
            return None;
        }
        if key == "parallel" {
            let val = attribute
                .value
                .trim()
                .trim_matches('\'')
                .trim_matches('"')
                .to_ascii_lowercase();
            if !matches!(val.as_str(), "safe" | "restricted" | "unsafe") {
                return Some(MutationResult::conflict(
                    "parameter \"parallel\" must be SAFE, RESTRICTED, or UNSAFE".to_string(),
                ));
            }
            return None;
        }
        let type_option = matches!(key.as_str(), "stype" | "stype1" | "mstype" | "basetype");
        if !type_option {
            return None;
        }
        let name = attribute.value.trim();
        if key == "basetype" && matches!(name.to_ascii_lowercase().as_str(), "any" | "*") {
            return None;
        }
        let resolved = name.eq_ignore_ascii_case("internal")
            || Self::is_polymorphic_aggregate_type(name)
            || self.resolve_type_reference(name).is_some()
            || self.builtin_types().resolve(name).is_some();
        if resolved {
            return None;
        }
        let provable = if let Some((schema, _)) = name.rsplit_once('.') {
            let norm_schema = Self::normalize_sql_identifier(schema.trim());
            norm_schema != "pg_catalog"
                && self
                    .baseline_coverage
                    .has(crate::_internal::db::cache::CatalogFamily::Types)
                && self
                    .baseline_schemas
                    .as_ref()
                    .is_none_or(|scoped| scoped.contains(&norm_schema))
        } else {
            self.baseline_schemas.is_none()
                && self
                    .baseline_coverage
                    .has(crate::_internal::db::cache::CatalogFamily::Types)
        };
        if provable {
            return Some(MutationResult::conflict(format!(
                "type \"{name}\" does not exist"
            )));
        }
        self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
        None
    }

    fn resolve_polymorphic_aggregate_return_type(
        &self,
        fn_state: &crate::_internal::model::function::FunctionState,
        actual_args: &[String],
    ) -> Option<String> {
        let ret = self.canonical_cast_type(&fn_state.return_type);
        let mut bound_elem: Option<String> = None;
        let mut bound_array: Option<String> = None;
        for (param_ty, actual_ty) in fn_state.arg_types.iter().zip(actual_args.iter()) {
            let p = self.canonical_cast_type(param_ty);
            let a = self.canonical_cast_type(actual_ty);
            if p == ret {
                return Some(a);
            }
            match p.as_str() {
                "anyelement"
                | "anynonarray"
                | "anyenum"
                | "anycompatible"
                | "anycompatiblenonarray" => {
                    if bound_elem.is_none() {
                        bound_elem = Some(a);
                    }
                }
                "anyarray" | "anycompatiblearray" => {
                    if let Some(elem) = a.strip_suffix("[]")
                        && bound_elem.is_none()
                    {
                        bound_elem = Some(elem.to_string());
                    }
                    if bound_array.is_none() {
                        bound_array = Some(a);
                    }
                }
                _ => {}
            }
        }
        match ret.as_str() {
            "anyelement"
            | "anynonarray"
            | "anyenum"
            | "anycompatible"
            | "anycompatiblenonarray" => bound_elem,
            "anyarray" | "anycompatiblearray" => {
                bound_array.or_else(|| bound_elem.map(|e| format!("{e}[]")))
            }
            _ => None,
        }
    }

    fn is_polymorphic_aggregate_type(ty: &str) -> bool {
        matches!(
            ty.trim().to_ascii_lowercase().as_str(),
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
        )
    }

    fn aggregate_type_matches_param(&self, expected: &str, param_ty: &str) -> bool {
        let exp_canon = self.canonical_cast_type(expected);
        let param_canon = self.canonical_cast_type(param_ty);
        if Self::is_polymorphic_aggregate_type(&exp_canon)
            || Self::is_polymorphic_aggregate_type(&param_canon)
        {
            return true;
        }
        if exp_canon == param_canon {
            return true;
        }
        let exp_base = self
            .resolve_type_reference(expected)
            .and_then(|id| self.domain_base_type_string(&id))
            .map(|base| self.canonical_cast_type(&base))
            .unwrap_or_else(|| exp_canon.clone());
        exp_base == param_canon
            || self
                .local
                .casts
                .is_binary_coercible(&exp_base, &param_canon)
    }

    fn domain_base_type_string(&self, id: &ObjectId) -> Option<String> {
        let mut current = id.clone();
        let mut visited = HashSet::new();
        while visited.insert(current.clone()) {
            let Some(TypeOverlay::Present(TypeState {
                kind:
                    TypeKind::Domain {
                        base_type,
                        base_type_id,
                        ..
                    },
                ..
            })) = self.local.types.get(&current)
            else {
                return None;
            };
            if let Some(next_id) = base_type_id
                && matches!(
                    self.local.types.get(next_id),
                    Some(TypeOverlay::Present(TypeState {
                        kind: TypeKind::Domain { .. },
                        ..
                    }))
                )
            {
                current = next_id.clone();
                continue;
            }
            return Some(base_type.clone());
        }
        None
    }

    pub(in crate::_internal::analysis::state) fn routine_catalog_authoritative_for_schema(
        &self,
        schema: &str,
    ) -> bool {
        if schema == "pg_catalog" {
            return false;
        }
        if !self
            .baseline_coverage
            .has(crate::_internal::db::cache::CatalogFamily::Routines)
        {
            return false;
        }
        match &self.baseline_schemas {
            None => true,
            Some(scoped) => scoped.contains(schema),
        }
    }

    /// Resolves and validates a `CREATE AGGREGATE` support function (`SFUNC`, `FINALFUNC`,
    /// `COMBINEFUNC`, `SERIALFUNC`, `DESERIALFUNC`, `MSFUNC`, `MINVFUNC`, `MFINALFUNC`) against
    /// PostgreSQL's required argument signature, implicit coercions, routine kind, and return type.
    fn validate_aggregate_support_function(
        &mut self,
        option_name: &str,
        raw_name: &str,
        expected_args: &[String],
        expected_return: Option<&str>,
    ) -> Result<Option<ObjectId>, MutationResult> {
        let (schema_hint, bare_name) = match raw_name.rsplit_once('.') {
            Some((s, n)) => (
                Some(Self::normalize_sql_identifier(s.trim())),
                Self::normalize_sql_identifier(n.trim()),
            ),
            None => (None, Self::normalize_sql_identifier(raw_name.trim())),
        };
        let expected_sig = expected_args.join(",");
        let exact_id = self.resolve_internal_routine_id(raw_name, &expected_sig);

        let resolved: Option<(ObjectId, FunctionState)> = if let Some(id) = exact_id
            && let Some(FunctionOverlay::Present(state)) = self.local.functions.get(&id)
        {
            Some((id, state.clone()))
        } else {
            let schemas: Vec<String> = match &schema_hint {
                Some(schema) => vec![schema.clone()],
                None => self
                    .routine_search_path()
                    .into_iter()
                    .filter_map(|entry| entry.searched_schema().map(str::to_string))
                    .collect(),
            };
            let mut chosen: Option<(ObjectId, FunctionState)> = None;
            for schema in &schemas {
                let mut exact_matches = Vec::new();
                let mut coerced_matches = Vec::new();
                for (id, overlay) in &self.local.functions {
                    let FunctionOverlay::Present(fn_state) = overlay else {
                        continue;
                    };
                    if id.schema != *schema || fn_state.bare_name() != bare_name {
                        continue;
                    }
                    // PostgreSQL's lookup_agg_function expands neither defaults nor VARIADIC
                    // parameters; a VARIADIC parameter stays an array parameter in pg_proc.
                    if expected_args.len() != fn_state.arg_types.len() {
                        continue;
                    }
                    let is_exact = expected_args.iter().enumerate().all(|(idx, exp)| {
                        self.canonical_cast_type(exp)
                            == self.canonical_cast_type(&fn_state.arg_types[idx])
                    });
                    if is_exact {
                        exact_matches.push((id.clone(), fn_state.clone()));
                        continue;
                    }
                    let is_coercible = expected_args.iter().enumerate().all(|(idx, exp)| {
                        self.aggregate_type_matches_param(exp, &fn_state.arg_types[idx])
                    });
                    if is_coercible {
                        coerced_matches.push((id.clone(), fn_state.clone()));
                    }
                }
                if exact_matches.len() == 1 {
                    chosen = exact_matches.pop();
                    break;
                }
                if !exact_matches.is_empty() {
                    self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
                    return Ok(None);
                }
                if coerced_matches.len() == 1 {
                    chosen = coerced_matches.pop();
                    break;
                }
                if !coerced_matches.is_empty() {
                    self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
                    return Ok(None);
                }
            }
            chosen
        };

        if let Some((id, fn_state)) = resolved {
            match fn_state.routine_kind {
                RoutineKind::Procedure => {
                    return Err(MutationResult::conflict(format!(
                        "function {}({}) is a procedure",
                        raw_name,
                        expected_args.join(", ")
                    )));
                }
                RoutineKind::Aggregate => {
                    return Err(MutationResult::conflict(format!(
                        "function {}({}) is an aggregate",
                        raw_name,
                        expected_args.join(", ")
                    )));
                }
                RoutineKind::Window => {
                    return Err(MutationResult::conflict(format!(
                        "function {}({}) is a window function",
                        raw_name,
                        expected_args.join(", ")
                    )));
                }
                RoutineKind::Function => {}
            }
            if let Some(exp_ret) = expected_return
                && !fn_state.return_type.is_empty()
            {
                let exp_canon = self.canonical_cast_type(exp_ret);
                let got_canon = self.canonical_cast_type(&fn_state.return_type);
                let exp_poly = Self::is_polymorphic_aggregate_type(&exp_canon);
                let got_poly = Self::is_polymorphic_aggregate_type(&got_canon);
                if !exp_poly && !got_poly && exp_canon != got_canon {
                    return Err(MutationResult::conflict(format!(
                        "return type of {option_name} function {raw_name} is {}, not {exp_ret}",
                        fn_state.return_type
                    )));
                }
                if !exp_poly && got_poly {
                    let has_poly_arg = fn_state
                        .arg_types
                        .iter()
                        .any(|t| Self::is_polymorphic_aggregate_type(&self.canonical_cast_type(t)));
                    let shape_ok = match got_canon.as_str() {
                        "anyarray" | "anycompatiblearray" => exp_canon.ends_with("[]"),
                        "anyrange" | "anycompatiblerange" => {
                            exp_canon.ends_with("range") && !exp_canon.ends_with("multirange")
                        }
                        "anymultirange" | "anycompatiblemultirange" => {
                            exp_canon.ends_with("multirange")
                        }
                        _ => true,
                    };
                    if !has_poly_arg || !shape_ok {
                        return Err(MutationResult::conflict(format!(
                            "return type of {option_name} function {raw_name} is {}, not {exp_ret}",
                            fn_state.return_type
                        )));
                    }
                }
            }
            return Ok(Some(id));
        }

        // Built-in pg_catalog routines are not synced into self.local.functions.
        let could_be_builtin = schema_hint
            .as_deref()
            .is_none_or(|schema| schema == "pg_catalog")
            && crate::_internal::model::builtin_routine::is_builtin_pg_catalog_routine_for_version(
                &bare_name,
                self.pg_version().num(),
            );
        if could_be_builtin {
            if let Some(allowed_sigs) = Self::known_builtin_aggregate_support_signatures(&bare_name)
            {
                let actual: Vec<String> = expected_args
                    .iter()
                    .map(|arg| self.canonical_cast_type(arg))
                    .collect();
                let matches_any = allowed_sigs.iter().any(|sig| {
                    sig.len() == actual.len()
                        && sig.iter().zip(&actual).all(|(exp, got)| {
                            exp == got || self.aggregate_type_matches_param(got, exp)
                        })
                });
                if !matches_any {
                    return Err(MutationResult::conflict(format!(
                        "function {}({}) does not exist",
                        raw_name,
                        expected_args.join(", ")
                    )));
                }
            }
            return Ok(None);
        }

        let provable = match &schema_hint {
            Some(schema) => self.routine_catalog_authoritative_for_schema(schema),
            None => {
                let path = self.routine_search_path();
                !path.is_empty()
                    && path.iter().all(|entry| match entry.searched_schema() {
                        Some("pg_catalog") => true,
                        Some(schema) => self.routine_catalog_authoritative_for_schema(schema),
                        None => false,
                    })
            }
        };
        if provable {
            return Err(MutationResult::conflict(format!(
                "function {}({}) does not exist",
                raw_name,
                expected_args.join(", ")
            )));
        }
        self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
        Ok(None)
    }

    fn known_builtin_aggregate_support_signatures(
        name: &str,
    ) -> Option<&'static [&'static [&'static str]]> {
        match name {
            "int2pl" | "int2mi" | "int2mul" | "int2div" | "int2smaller" | "int2larger" => {
                Some(&[&["smallint", "smallint"]])
            }
            "int4pl" | "int4mi" | "int4mul" | "int4div" | "int4smaller" | "int4larger"
            | "int4and" | "int4or" | "int4xor" => Some(&[&["integer", "integer"]]),
            "int8pl" | "int8mi" | "int8mul" | "int8div" | "int8smaller" | "int8larger"
            | "int8and" | "int8or" | "int8xor" => Some(&[&["bigint", "bigint"]]),
            "int4_sum" => Some(&[&["bigint", "integer"]]),
            "int2_sum" => Some(&[&["bigint", "smallint"]]),
            "int8_sum" => Some(&[&["numeric", "bigint"]]),
            "float4pl" | "float4mi" | "float4mul" | "float4div" | "float4smaller"
            | "float4larger" => Some(&[&["real", "real"]]),
            "float8pl" | "float8mi" | "float8mul" | "float8div" | "float8smaller"
            | "float8larger" => Some(&[&["double precision", "double precision"]]),
            "numeric_add" | "numeric_sub" | "numeric_mul" | "numeric_div" | "numeric_smaller"
            | "numeric_larger" => Some(&[&["numeric", "numeric"]]),
            "textcat" | "text_smaller" | "text_larger" => Some(&[&["text", "text"]]),
            "booland_statefunc" | "boolor_statefunc" => Some(&[&["boolean", "boolean"]]),
            _ => None,
        }
    }

    /// Validates and applies `CREATE [OR REPLACE] AGGREGATE`, checking `SFUNC`, `STYPE`, `FINALFUNC`,
    /// `COMBINEFUNC`, `SERIALFUNC`/`DESERIALFUNC`, moving-aggregate callbacks (`MSFUNC`/`MINVFUNC`/`MFINALFUNC`),
    /// and recording dependency edges on all referenced types and functions.
    pub(in crate::_internal::analysis::state) fn apply_create_aggregate(
        &mut self,
        aggregate: &CreateAggregateMutation,
    ) -> MutationResult {
        if let Err(result) = self.ensure_creation_target(&aggregate.id) {
            return result;
        }
        match self.routine_lookup(&aggregate.id, |kind| kind == RoutineKind::Aggregate) {
            RoutineLookup::Present if aggregate.or_replace => {}
            RoutineLookup::WrongKind if aggregate.or_replace => {
                return MutationResult::conflict(format!(
                    "cannot change routine kind for '{}'",
                    aggregate.id
                ));
            }
            RoutineLookup::Present | RoutineLookup::WrongKind => {
                return MutationResult::conflict(format!(
                    "routine '{}' already exists",
                    aggregate.id
                ));
            }
            RoutineLookup::Unknown => {
                self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
            }
            RoutineLookup::Tombstone | RoutineLookup::AuthoritativelyAbsent => {}
        }
        // The definition is retained, and the parts PostgreSQL resolves by
        // name are checked here: a support function or a state type that no
        // modeled object carries is refused, exactly as `lookup_agg_function`
        // and the type lookup refuse it. Anything beyond a name — the
        // signature a transition function has to match, the state type it has
        // to return, and the aggregate's own operator set — cannot be decided
        // from a name alone and is left to the evidence below.
        if !aggregate.definition.is_empty() {
            let has_option = |names: &[&str]| {
                aggregate.definition.iter().any(|attr| {
                    names
                        .iter()
                        .any(|candidate| attr.name.eq_ignore_ascii_case(candidate))
                })
            };
            let hypothetical_enabled = aggregate.definition.iter().any(|attr| {
                attr.name.eq_ignore_ascii_case("hypothetical")
                    && !matches!(
                        attr.value.trim().to_ascii_lowercase().as_str(),
                        "false" | "f" | "0"
                    )
            });
            if hypothetical_enabled
                && aggregate.kind == crate::_internal::model::aggregate::AggregateKind::Normal
            {
                return MutationResult::conflict(
                    "only ordered-set aggregates can be hypothetical".to_string(),
                );
            }
            if !has_option(&["stype", "stype1"]) {
                return MutationResult::conflict("aggregate stype must be specified".to_string());
            }
            if !has_option(&["sfunc", "sfunc1"]) {
                return MutationResult::conflict("aggregate sfunc must be specified".to_string());
            }
            if has_option(&["mstype"]) {
                if aggregate.kind != crate::_internal::model::aggregate::AggregateKind::Normal {
                    return MutationResult::conflict(
                        "moving-aggregate mode is not supported for ordered-set aggregates"
                            .to_string(),
                    );
                }
                if !has_option(&["msfunc"]) {
                    return MutationResult::conflict(
                        "aggregate msfunc must be specified when mstype is specified".to_string(),
                    );
                }
                if !has_option(&["minvfunc"]) {
                    return MutationResult::conflict(
                        "aggregate minvfunc must be specified when mstype is specified".to_string(),
                    );
                }
            } else {
                for disallowed in ["msfunc", "minvfunc", "mfinalfunc", "minitcond"] {
                    if has_option(&[disallowed]) {
                        return MutationResult::conflict(format!(
                            "aggregate {disallowed} must not be specified without mstype"
                        ));
                    }
                }
                if aggregate.definition.iter().any(|attr| {
                    attr.name.eq_ignore_ascii_case("msspace")
                        && attr.value.trim().trim_matches('\'').parse::<i64>() != Ok(0)
                }) {
                    return MutationResult::conflict(
                        "aggregate msspace must not be specified without mstype".to_string(),
                    );
                }
            }
        }
        if aggregate.kind == crate::_internal::model::aggregate::AggregateKind::Hypothetical
            && aggregate.direct_count < aggregate.params.len()
        {
            let num_aggregated = aggregate.params.len() - aggregate.direct_count;
            let has_variadic = aggregate
                .params
                .iter()
                .any(|p| matches!(p.mode, ParamModeFact::Variadic));
            let canonical = |raw: &str| {
                if let Some(id) = self.resolve_type_reference(raw) {
                    return id.to_string();
                }
                crate::_internal::analysis::resolver::Resolver::normalize_function_arg_type(
                    raw,
                    self.builtin_types(),
                )
                .render()
            };
            let direct_slice = &aggregate.params[..aggregate.direct_count];
            let aggregated_slice = &aggregate.params[aggregate.direct_count..];
            let matches_tail = aggregate.direct_count >= num_aggregated
                && direct_slice[aggregate.direct_count - num_aggregated..]
                    .iter()
                    .zip(aggregated_slice.iter())
                    .all(|(d, a)| canonical(&d.ty) == canonical(&a.ty));
            if has_variadic || !matches_tail {
                return MutationResult::conflict(
                    "a hypothetical-set aggregate must have direct arguments matching its aggregated arguments"
                        .to_string(),
                );
            }
        }
        for attribute in &aggregate.definition {
            if let Some(result) = self.check_aggregate_attribute(attribute) {
                return result;
            }
        }
        let find_opt = |names: &[&str]| -> Option<String> {
            aggregate
                .definition
                .iter()
                .find(|attr| names.iter().any(|n| attr.name.eq_ignore_ascii_case(n)))
                .map(|attr| attr.value.trim().to_string())
        };
        let bool_opt = |name: &str| -> bool {
            aggregate.definition.iter().any(|attr| {
                attr.name.eq_ignore_ascii_case(name)
                    && !matches!(
                        attr.value.trim().to_ascii_lowercase().as_str(),
                        "false" | "f" | "0" | "no" | "off"
                    )
            })
        };
        let stype_raw = find_opt(&["stype", "stype1"]);
        let sfunc_raw = find_opt(&["sfunc", "sfunc1"]);
        let finalfunc_raw = find_opt(&["finalfunc"]);
        let combinefunc_raw = find_opt(&["combinefunc"]);
        let serialfunc_raw = find_opt(&["serialfunc"]);
        let deserialfunc_raw = find_opt(&["deserialfunc"]);
        let mstype_raw = find_opt(&["mstype"]);
        let msfunc_raw = find_opt(&["msfunc"]);
        let minvfunc_raw = find_opt(&["minvfunc"]);
        let mfinalfunc_raw = find_opt(&["mfinalfunc"]);
        let finalfunc_extra = bool_opt("finalfunc_extra");
        let mfinalfunc_extra = bool_opt("mfinalfunc_extra");

        if (serialfunc_raw.is_some() || deserialfunc_raw.is_some())
            && let Some(stype) = stype_raw.as_deref()
            && !self
                .canonical_cast_type(stype)
                .eq_ignore_ascii_case("internal")
        {
            return MutationResult::conflict(
                "serialization functions may be specified only when the aggregate transition data type is internal"
                    .to_string(),
            );
        }

        let aggregated_params: &[crate::_internal::analysis::facts::ParamFact] =
            if aggregate.kind == crate::_internal::model::aggregate::AggregateKind::Normal {
                &aggregate.params[..]
            } else {
                &aggregate.params[aggregate.direct_count.min(aggregate.params.len())..]
            };
        let mut resolved_support_ids: Vec<(String, ObjectId)> = Vec::new();

        if let (Some(stype), Some(sfunc)) = (stype_raw.as_deref(), sfunc_raw.as_deref()) {
            let mut sfunc_args = vec![self.canonical_cast_type(stype)];
            for p in aggregated_params {
                sfunc_args.push(self.canonical_cast_type(&p.ty));
            }
            match self.validate_aggregate_support_function("sfunc", sfunc, &sfunc_args, Some(stype))
            {
                Ok(Some(id)) => resolved_support_ids.push(("sfunc".to_string(), id)),
                Ok(None) => {}
                Err(conflict) => return conflict,
            }
        }

        if let (Some(stype), Some(combinefunc)) = (stype_raw.as_deref(), combinefunc_raw.as_deref())
        {
            let stype_canon = self.canonical_cast_type(stype);
            let args = vec![stype_canon.clone(), stype_canon];
            match self.validate_aggregate_support_function(
                "combinefunc",
                combinefunc,
                &args,
                Some(stype),
            ) {
                Ok(Some(id)) => resolved_support_ids.push(("combinefunc".to_string(), id)),
                Ok(None) => {}
                Err(conflict) => return conflict,
            }
        }

        if let Some(serialfunc) = serialfunc_raw.as_deref() {
            let args = vec!["internal".to_string()];
            match self.validate_aggregate_support_function(
                "serialfunc",
                serialfunc,
                &args,
                Some("bytea"),
            ) {
                Ok(Some(id)) => resolved_support_ids.push(("serialfunc".to_string(), id)),
                Ok(None) => {}
                Err(conflict) => return conflict,
            }
        }

        if let Some(deserialfunc) = deserialfunc_raw.as_deref() {
            let args = vec!["bytea".to_string(), "internal".to_string()];
            match self.validate_aggregate_support_function(
                "deserialfunc",
                deserialfunc,
                &args,
                Some("internal"),
            ) {
                Ok(Some(id)) => resolved_support_ids.push(("deserialfunc".to_string(), id)),
                Ok(None) => {}
                Err(conflict) => return conflict,
            }
        }

        if let (Some(mstype), Some(msfunc)) = (mstype_raw.as_deref(), msfunc_raw.as_deref()) {
            let mut args = vec![self.canonical_cast_type(mstype)];
            for p in aggregated_params {
                args.push(self.canonical_cast_type(&p.ty));
            }
            match self.validate_aggregate_support_function("msfunc", msfunc, &args, Some(mstype)) {
                Ok(Some(id)) => resolved_support_ids.push(("msfunc".to_string(), id)),
                Ok(None) => {}
                Err(conflict) => return conflict,
            }
        }

        if let (Some(mstype), Some(minvfunc)) = (mstype_raw.as_deref(), minvfunc_raw.as_deref()) {
            let mut args = vec![self.canonical_cast_type(mstype)];
            for p in aggregated_params {
                args.push(self.canonical_cast_type(&p.ty));
            }
            match self.validate_aggregate_support_function(
                "minvfunc",
                minvfunc,
                &args,
                Some(mstype),
            ) {
                Ok(Some(id)) => resolved_support_ids.push(("minvfunc".to_string(), id)),
                Ok(None) => {}
                Err(conflict) => return conflict,
            }
        }

        let (derived_return_type, derived_return_type_id, resolved_finalfunc_id) =
            match finalfunc_raw.as_deref() {
                Some(ff_name) => {
                    let stype_sig = stype_raw
                        .as_deref()
                        .map(|ty| self.canonical_cast_type(ty))
                        .unwrap_or_default();
                    let mut ff_args = Vec::new();
                    if !stype_sig.is_empty() {
                        ff_args.push(stype_sig);
                        let extra_params = if finalfunc_extra {
                            &aggregate.params[..]
                        } else if aggregate.kind
                            != crate::_internal::model::aggregate::AggregateKind::Normal
                        {
                            &aggregate.params[..aggregate.direct_count.min(aggregate.params.len())]
                        } else {
                            &[]
                        };
                        for p in extra_params {
                            ff_args.push(self.canonical_cast_type(&p.ty));
                        }
                    }
                    let routine_id = if !ff_args.is_empty() {
                        match self.validate_aggregate_support_function(
                            "finalfunc",
                            ff_name,
                            &ff_args,
                            None,
                        ) {
                            Ok(id) => id,
                            Err(conflict) => return conflict,
                        }
                    } else {
                        None
                    };
                    if let Some(ref rid) = routine_id {
                        resolved_support_ids.push(("finalfunc".to_string(), rid.clone()));
                    }
                    if let Some(ref rid) = routine_id
                        && let Some(FunctionOverlay::Present(ff_state)) =
                            self.local.functions.get(rid)
                    {
                        if Self::is_polymorphic_aggregate_type(&ff_state.return_type) {
                            let resolved_ty = self
                                .resolve_polymorphic_aggregate_return_type(ff_state, &ff_args)
                                .unwrap_or_else(|| stype_raw.clone().unwrap_or_default());
                            let resolved_id = self.resolve_type_reference(&resolved_ty);
                            (resolved_ty, resolved_id, Some(rid.clone()))
                        } else {
                            (
                                ff_state.return_type.clone(),
                                ff_state.return_type_id.clone(),
                                Some(rid.clone()),
                            )
                        }
                    } else {
                        (String::new(), None, routine_id)
                    }
                }
                None => (
                    stype_raw.clone().unwrap_or_default(),
                    stype_raw
                        .as_deref()
                        .and_then(|ty| self.resolve_type_reference(ty)),
                    None,
                ),
            };

        if let Some(mstype) = mstype_raw.as_deref() {
            let moving_return_type = match mfinalfunc_raw.as_deref() {
                Some(mff_name) => {
                    let mut mff_args = vec![self.canonical_cast_type(mstype)];
                    if mfinalfunc_extra {
                        for p in &aggregate.params {
                            mff_args.push(self.canonical_cast_type(&p.ty));
                        }
                    }
                    let mff_id = match self.validate_aggregate_support_function(
                        "mfinalfunc",
                        mff_name,
                        &mff_args,
                        None,
                    ) {
                        Ok(id) => id,
                        Err(conflict) => return conflict,
                    };
                    if let Some(ref rid) = mff_id {
                        resolved_support_ids.push(("mfinalfunc".to_string(), rid.clone()));
                    }
                    mff_id
                        .and_then(|rid| match self.local.functions.get(&rid) {
                            Some(FunctionOverlay::Present(st)) => {
                                if Self::is_polymorphic_aggregate_type(&st.return_type) {
                                    Some(
                                        self.resolve_polymorphic_aggregate_return_type(
                                            st, &mff_args,
                                        )
                                        .unwrap_or_else(|| mstype.to_string()),
                                    )
                                } else {
                                    Some(st.return_type.clone())
                                }
                            }
                            _ => None,
                        })
                        .unwrap_or_default()
                }
                None => mstype.to_string(),
            };
            if !derived_return_type.is_empty() && !moving_return_type.is_empty() {
                let reg_canon = self.canonical_cast_type(&derived_return_type);
                let mov_canon = self.canonical_cast_type(&moving_return_type);
                if !Self::is_polymorphic_aggregate_type(&reg_canon)
                    && !Self::is_polymorphic_aggregate_type(&mov_canon)
                    && reg_canon != mov_canon
                {
                    return MutationResult::conflict(format!(
                        "moving-aggregate return type {} does not match aggregate return type {}",
                        moving_return_type, derived_return_type
                    ));
                }
            }
        }
        if aggregate.or_replace
            && let Some(existing) = self.existing_routine(&aggregate.id)
        {
            if let Some(existing_agg) = existing.aggregate {
                if existing_agg.kind != aggregate.kind {
                    return MutationResult::conflict(format!(
                        "cannot change routine kind for '{}'",
                        aggregate.id
                    ));
                }
                if existing_agg.direct_count != aggregate.direct_count {
                    return MutationResult::conflict(
                        "cannot change number of direct arguments of an aggregate function"
                            .to_string(),
                    );
                }
            }
            if !existing.return_type.is_empty()
                && !derived_return_type.is_empty()
                && let Err(result) = self.check_routine_replacement(
                    &existing,
                    &aggregate.id,
                    &aggregate.params,
                    Some(&RetTypeFact::Scalar {
                        ty: derived_return_type.clone(),
                        setof: false,
                    }),
                )
            {
                return result;
            }
        }
        if !aggregate.definition.is_empty() {
            self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
        }
        self.snapshot_function(&aggregate.id);
        if !matches!(
            self.local.functions.get(&aggregate.id),
            Some(FunctionOverlay::Present(_))
        ) && self.baseline_functions.contains(&aggregate.id)
        {
            self.snapshot_baseline_set_rename(
                crate::_internal::analysis::transaction::BaselineSet::Functions,
                &aggregate.id,
                &aggregate.id,
            );
            self.baseline_functions.remove(&aggregate.id);
        }
        let aggregate_parameters = Self::routine_parameters(&aggregate.params, None);
        self.local.functions.insert(
            aggregate.id.clone(),
            FunctionOverlay::Present(FunctionState {
                id: aggregate.id.clone(),
                // PostgreSQL only auto-creates range constructors, never a
                // procedure or aggregate, so neither can be type-owned.
                internal_type_owner: None,
                routine_kind: RoutineKind::Aggregate,
                arg_types: aggregate_parameters
                    .iter()
                    .filter(|parameter| parameter.mode.is_input())
                    .map(|parameter| parameter.ty.clone())
                    .collect(),
                arg_type_ids: aggregate_parameters
                    .iter()
                    .filter(|parameter| parameter.mode.is_input())
                    .map(|parameter| self.resolve_type_reference(&parameter.ty))
                    .collect(),
                return_type: derived_return_type,
                return_type_id: derived_return_type_id,
                returns_set: false,
                parameters: aggregate_parameters,
                default_count: Self::routine_default_count(&aggregate.params, None),
                volatility: Volatility::Immutable,
                language: "internal".to_string(),
                security: SecurityMode::Invoker,
                aggregate: Some(crate::_internal::model::aggregate::AggregateMetadata::new(
                    aggregate.kind,
                    aggregate.direct_count,
                )),
                owner: self
                    .local
                    .functions
                    .get(&aggregate.id)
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
                    .get(&aggregate.id)
                    .and_then(|overlay| match overlay {
                        FunctionOverlay::Present(existing) => {
                            Some(existing.dependent_extensions.clone())
                        }
                        FunctionOverlay::Dropped => None,
                    })
                    .unwrap_or_default(),
                support_function: None,
                config: Vec::new(),
            }),
        );
        let _ = resolved_finalfunc_id;
        self.record_aggregate_dependencies(aggregate, &resolved_support_ids);
        MutationResult::Applied
    }

    /// Validates and applies `ALTER AGGREGATE` (`RENAME TO`, `OWNER TO`, or `SET SCHEMA`).
    pub(in crate::_internal::analysis::state) fn apply_alter_aggregate(
        &mut self,
        aggregate: &AlterAggregateMutation,
    ) -> MutationResult {
        match self.routine_lookup(&aggregate.id, |kind| kind == RoutineKind::Aggregate) {
            RoutineLookup::Present => {}
            RoutineLookup::WrongKind => {
                return MutationResult::conflict(format!("'{}' is not an aggregate", aggregate.id));
            }
            RoutineLookup::Tombstone | RoutineLookup::AuthoritativelyAbsent => {
                return MutationResult::conflict(format!(
                    "aggregate '{}' does not exist",
                    aggregate.id
                ));
            }
            RoutineLookup::Unknown if aggregate.id.schema == "pg_catalog" => {
                self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
            }
            RoutineLookup::Unknown => {
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
        }
        match &aggregate.action {
            AlterFunctionAction::Rename { to, .. } => {
                let signature = aggregate
                    .id
                    .name
                    .find('(')
                    .map(|index| &aggregate.id.name[index..])
                    .unwrap_or("");
                let new_id = ObjectId::new(aggregate.id.schema.clone(), format!("{to}{signature}"));
                if let Err(result) = self.validate_function_move(&aggregate.id, &new_id) {
                    return result;
                }
                self.move_function(&aggregate.id, &new_id);
            }
            AlterFunctionAction::SchemaChange { new_schema } => {
                let new_id = ObjectId::new(new_schema.clone(), aggregate.id.name.clone());
                if let Err(result) = self.validate_function_move(&aggregate.id, &new_id) {
                    return result;
                }
                self.move_function(&aggregate.id, &new_id);
            }
            AlterFunctionAction::OwnerChange(owner) => {
                return self.apply_routine_owner_change(&aggregate.id, owner);
            }
            _ => unreachable!("aggregate extraction only emits rename, owner, or schema"),
        }
        MutationResult::Applied
    }

    /// Drop one routine and the objects a routine CASCADE takes with it: the
    /// views that call it, and every trigger defined on it.
    ///
    /// `dropped` carries every routine the statement is dropping, so a view
    /// whose call never resolved survives while any overload of its written
    /// name remains. Returns whether such a surviving reference exists.
    pub(in crate::_internal::analysis::state) fn routine_call_reference_exists(
        &self,
        name: &ObjectId,
    ) -> bool {
        let bare = &name.name;
        if !name.inferred_schema {
            let in_schema = self.local.functions.iter().any(|(id, overlay)| {
                matches!(overlay, FunctionOverlay::Present(state) if id.schema == name.schema && state.bare_name() == bare)
            }) || matches!(
                self.local.types.get(&ObjectId::new(&name.schema, bare)),
                Some(TypeOverlay::Present(_))
            ) || matches!(
                self.local.relations.get(&ObjectId::new(&name.schema, bare)),
                Some(RelationOverlay::Present(_))
            );
            if in_schema {
                return true;
            }
            if name.schema == "pg_catalog" {
                return crate::_internal::model::builtin_routine::is_builtin_pg_catalog_routine_for_version(
                    bare,
                    self.pg_version().num(),
                ) || self.local.aggregates.signatures(bare).is_some()
                    || self.builtin_types().resolve(bare).is_some();
            }
            return false;
        }
        self.routine_named(bare)
            || crate::_internal::model::builtin_routine::is_builtin_pg_catalog_routine_for_version(
                bare,
                self.pg_version().num(),
            )
            || self.local.aggregates.signatures(bare).is_some()
            || self.resolve_type_reference(bare).is_some()
            || self.builtin_types().resolve(bare).is_some()
    }

    /// Executes `DROP FUNCTION/PROCEDURE/AGGREGATE/ROUTINE ... CASCADE`, recursively dropping
    /// dependent triggers, views, routines, extended statistics, and casts.
    pub(in crate::_internal::analysis::state) fn apply_routine_cascade_drop(
        &mut self,
        id: &ObjectId,
        dependent_triggers: &[(ObjectId, ObjectId)],
        dependent_views: &[(ObjectId, Option<ObjectId>)],
        dropped: &HashSet<ObjectId>,
    ) -> bool {
        let computed_triggers: Vec<(ObjectId, ObjectId)> = if dependent_triggers.is_empty() {
            self.local
                .graph
                .edges()
                .iter()
                .filter_map(|edge| {
                    let DependencyKind::TriggerOnTable { function_id, .. } = &edge.kind else {
                        return None;
                    };
                    (function_id == id && !self.co_dropped_objects.contains(&edge.dependent))
                        .then(|| (edge.dependent.clone(), edge.referenced.clone()))
                })
                .collect()
        } else {
            Vec::new()
        };
        let dependent_triggers = if dependent_triggers.is_empty() {
            computed_triggers.as_slice()
        } else {
            dependent_triggers
        };
        let computed_views: Vec<(ObjectId, Option<ObjectId>)> = if dependent_views.is_empty() {
            self.local
                .graph
                .views_for_function(id)
                .into_iter()
                .filter_map(|edge| {
                    let DependencyKind::ViewUsesRoutine { unresolved_name } = &edge.kind else {
                        return None;
                    };
                    (!self.co_dropped_objects.contains(&edge.dependent))
                        .then(|| (edge.dependent.clone(), unresolved_name.clone()))
                })
                .collect()
        } else {
            Vec::new()
        };
        let dependent_views = if dependent_views.is_empty() {
            computed_views.as_slice()
        } else {
            dependent_views
        };
        let mut dependent_types: Vec<ObjectId> = self
            .types_requiring_routine(id)
            .into_iter()
            .map(|(type_id, _)| type_id)
            .collect();
        self.drop_routine_with_edges(id);

        // A name-only view reference is definitely cleared by this statement
        // only when every overload of its written name is being dropped.
        // Otherwise the view may call a surviving overload: it stays, and the
        // chain stops being exact.
        let mut surviving_reference = false;
        let mut dropped_views: Vec<ObjectId> = Vec::new();
        for (view_id, unresolved_name) in dependent_views {
            let covered = match unresolved_name {
                None => true,
                Some(name) => self
                    .routine_overloads_under(name)
                    .all(|overload| dropped.contains(overload)),
            };
            if covered {
                dropped_views.push(view_id.clone());
            } else {
                surviving_reference = true;
            }
        }
        self.drop_cascaded_views(&dropped_views);
        for (trigger_id, table_id) in dependent_triggers.iter() {
            let trigger_name =
                self.local
                    .triggers
                    .get(trigger_id)
                    .and_then(|overlay| match overlay {
                        TriggerOverlay::Present(trigger) => Some(trigger.name.clone()),
                        TriggerOverlay::Dropped => None,
                    });
            self.snapshot_trigger(trigger_id);
            self.local
                .triggers
                .insert(trigger_id.clone(), TriggerOverlay::Dropped);
            self.snapshot_relation(table_id);
            if let Some(RelationOverlay::Present(relation)) = self.local.relations.get_mut(table_id)
                && let Some(trigger_name) = trigger_name
            {
                relation.triggers.remove(&trigger_name);
            }
        }
        if !dependent_triggers.is_empty() {
            self.snapshot_graph_full();
            self.local.graph.retain_edges(|edge| {
                !dependent_triggers
                    .iter()
                    .any(|(trigger_id, _)| edge.dependent == *trigger_id)
            });
        }
        if !dependent_types.is_empty() {
            dependent_types.sort();
            dependent_types.dedup();
            if !self.apply_type_cascade(&dependent_types) {
                self.taint(
                    EvidenceCode::CatalogCoverageIncomplete,
                    EvidenceScope::Chain,
                );
            }
        }
        let dependent_routines: Vec<ObjectId> = self
            .local
            .graph
            .routines_for_function(id)
            .into_iter()
            .filter(|edge| {
                !dropped.contains(&edge.dependent)
                    && matches!(
                        self.local.functions.get(&edge.dependent),
                        Some(FunctionOverlay::Present(_))
                    )
            })
            .map(|edge| edge.dependent.clone())
            .collect();
        if !dependent_routines.is_empty() {
            let mut next_dropped = dropped.clone();
            next_dropped.extend(dependent_routines.iter().cloned());
            for routine_id in dependent_routines {
                let triggers: Vec<(ObjectId, ObjectId)> = self
                    .local
                    .graph
                    .edges()
                    .iter()
                    .filter_map(|edge| {
                        let DependencyKind::TriggerOnTable { function_id, .. } = &edge.kind else {
                            return None;
                        };
                        (function_id == &routine_id)
                            .then(|| (edge.dependent.clone(), edge.referenced.clone()))
                    })
                    .collect();
                let views: Vec<(ObjectId, Option<ObjectId>)> = self
                    .local
                    .graph
                    .views_for_function(&routine_id)
                    .into_iter()
                    .filter_map(|edge| {
                        let DependencyKind::ViewUsesRoutine { unresolved_name } = &edge.kind else {
                            return None;
                        };
                        Some((edge.dependent.clone(), unresolved_name.clone()))
                    })
                    .collect();
                if self.apply_routine_cascade_drop(&routine_id, &triggers, &views, &next_dropped) {
                    surviving_reference = true;
                }
            }
        }
        surviving_reference
    }

    /// Drop views a routine cascade removes, together with everything that
    /// depends on them: PostgreSQL's CASCADE is transitive.
    fn drop_cascaded_views(&mut self, views: &[ObjectId]) {
        let mut seeds: Vec<ObjectId> = Vec::new();
        for view in views {
            if !seeds.contains(view) {
                seeds.push(view.clone());
            }
        }
        if seeds.is_empty() {
            return;
        }
        let _ = self.apply_drop_relation_family(&seeds, true, "view");
    }

    /// Drop aggregates after preflighting targets and cascading dependent views.
    pub(in crate::_internal::analysis::state) fn apply_drop_aggregate(
        &mut self,
        aggregate: &DropAggregateMutation,
    ) -> MutationResult {
        let mut targets = Vec::new();
        for signature in &aggregate.signatures {
            let signature_name = format!(
                "{}({})",
                signature.name.name.resolve(),
                signature.params.join(",")
            );
            let schema = self.resolve_function_schema(&signature.name, &signature_name);
            let id = ObjectId::new(schema, signature_name);
            if let Some(result) = self.extension_member_drop_conflict(
                crate::_internal::model::extension::ExtensionMemberKind::Routine,
                &id,
                "aggregate",
            ) {
                return result;
            }
            match self.routine_lookup(&id, |kind| kind == RoutineKind::Aggregate) {
                RoutineLookup::Present => {
                    if !targets.contains(&id) {
                        targets.push(id);
                    }
                }
                RoutineLookup::WrongKind => {
                    return MutationResult::conflict(format!("aggregate '{}' does not exist", id));
                }
                RoutineLookup::Tombstone | RoutineLookup::AuthoritativelyAbsent
                    if aggregate.if_exists => {}
                RoutineLookup::Tombstone | RoutineLookup::AuthoritativelyAbsent => {
                    return MutationResult::conflict(format!("aggregate '{}' does not exist", id));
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
            }
        }
        if targets.is_empty() {
            return MutationResult::NoOp;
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
        let dependent_views: Vec<(ObjectId, Option<ObjectId>)> = targets
            .iter()
            .flat_map(|id| {
                self.local
                    .graph
                    .views_for_function(id)
                    .into_iter()
                    .filter_map(|edge| {
                        let DependencyKind::ViewUsesRoutine { unresolved_name } = &edge.kind else {
                            return None;
                        };
                        (!self.co_dropped_objects.contains(&edge.dependent))
                            .then(|| (edge.dependent.clone(), unresolved_name.clone()))
                    })
            })
            .collect();
        if !dependent_views.is_empty() && !aggregate.cascade {
            let definite = dependent_views.iter().find(|(_, unresolved_name)| {
                unresolved_name
                    .as_ref()
                    .is_none_or(|name| self.routine_overloads_under(name).count() <= 1)
            });
            if let Some((view, _)) = definite {
                return MutationResult::conflict(format!(
                    "aggregate '{}' is required by view '{}'; use CASCADE",
                    targets[0], view
                ));
            }
            return self.unresolved(EvidenceCode::UnresolvedReference);
        }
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
            if !dependent_routines.is_empty() && !aggregate.cascade {
                return MutationResult::conflict(format!(
                    "aggregate '{}' is required by routine '{}'; use CASCADE",
                    id, dependent_routines[0]
                ));
            }
        }
        let dropped_ids: HashSet<ObjectId> = targets.iter().cloned().collect();
        let mut surviving_reference = false;
        for id in &targets {
            if aggregate.cascade {
                let views_for_id: Vec<(ObjectId, Option<ObjectId>)> = self
                    .local
                    .graph
                    .views_for_function(id)
                    .into_iter()
                    .filter_map(|edge| {
                        let DependencyKind::ViewUsesRoutine { unresolved_name } = &edge.kind else {
                            return None;
                        };
                        (!self.co_dropped_objects.contains(&edge.dependent))
                            .then(|| (edge.dependent.clone(), unresolved_name.clone()))
                    })
                    .collect();
                if self.apply_routine_cascade_drop(id, &[], &views_for_id, &dropped_ids) {
                    surviving_reference = true;
                }
            } else {
                self.drop_routine_with_edges(id);
            }
        }
        if surviving_reference {
            self.taint(EvidenceCode::UnresolvedReference, EvidenceScope::Chain);
        }
        MutationResult::Applied
    }

    fn normalize_sql_identifier(raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
            trimmed[1..trimmed.len() - 1].replace("\"\"", "\"")
        } else {
            trimmed.to_ascii_lowercase()
        }
    }

    fn unwrap_domain_to_canonical_type(&self, raw_type: &str) -> String {
        let mut current = raw_type.trim().to_string();
        for _ in 0..8 {
            let Some(type_id) = self.resolve_type_reference(&current) else {
                break;
            };
            let Some(crate::_internal::model::types::TypeOverlay::Present(state)) =
                self.local.types.get(&type_id)
            else {
                return type_id.to_string();
            };
            if let crate::_internal::model::types::TypeKind::Domain { base_type, .. } = &state.kind
            {
                current = base_type.clone();
            } else {
                return type_id.to_string();
            }
        }
        self.canonical_cast_type(&current)
    }

    /// Infers the concrete data type of a routine's `RETURN` expression from literals, casts,
    /// referenced table columns, parameters, or called functions.
    fn resolve_routine_return_expr_type(
        &self,
        expr: &crate::_internal::analysis::mutations::RoutineReturnExprMutation,
        params: &[crate::_internal::analysis::facts::ParamFact],
    ) -> Option<String> {
        use crate::_internal::analysis::mutations::RoutineReturnExprMutation;
        match expr {
            RoutineReturnExprMutation::LiteralType(ty)
            | RoutineReturnExprMutation::ExplicitCast(ty)
            | RoutineReturnExprMutation::ParameterType(ty) => Some(ty.clone()),
            RoutineReturnExprMutation::Column {
                relation: Some(rel_id),
                column,
            } => {
                let Some(RelationOverlay::Present(rel)) = self.local.relations.get(rel_id) else {
                    return None;
                };
                if let Some(col) = rel.get_column(column) {
                    return col.data_type.clone();
                }
                if rel.columns_complete {
                    return params
                        .iter()
                        .find(|p| p.name.as_deref() == Some(column.as_str()))
                        .map(|p| p.ty.clone());
                }
                None
            }
            RoutineReturnExprMutation::Column { relation: None, .. } => None,
            RoutineReturnExprMutation::RoutineCall(name_id) => {
                let mut candidates = self.routine_overloads_under(name_id);
                let first = candidates.next()?;
                if candidates.next().is_some() {
                    return None;
                }
                let Some(FunctionOverlay::Present(func)) = self.local.functions.get(first) else {
                    return None;
                };
                (!func.return_type.is_empty() && !func.return_type.starts_with("TABLE("))
                    .then(|| func.return_type.clone())
            }
            RoutineReturnExprMutation::MultiColumn => None,
        }
    }

    /// Validates a SQL routine body (`BEGIN ATOMIC` or `LANGUAGE sql AS $$...$$` when `check_function_bodies` is on)
    /// against current relations, columns, routines, cast types, and declared return type.
    pub(in crate::_internal::analysis::state) fn validate_routine_body(
        &mut self,
        is_procedure: bool,
        params: &[crate::_internal::analysis::facts::ParamFact],
        return_type: Option<&RetTypeFact>,
        deps: &crate::_internal::analysis::mutations::RoutineBodyDependencies,
    ) -> Result<(), MutationResult> {
        if deps.has_syntax_error {
            return Err(MutationResult::conflict(
                "syntax error in function body".to_string(),
            ));
        }
        if let Some(col) = deps.unqualified_columns.first() {
            return Err(MutationResult::conflict(format!(
                "column \"{col}\" does not exist"
            )));
        }
        for rel_dep in &deps.relations {
            match self.local.relations.get(&rel_dep.relation) {
                Some(RelationOverlay::Present(rel)) => {
                    if let Some(ref col) = rel_dep.column
                        && rel.columns_complete
                        && !rel.has_column(col)
                        && !params.iter().any(|p| p.name.as_deref() == Some(col.as_str()))
                        && !matches!(
                            col.as_str(),
                            "ctid" | "xmin" | "xmax" | "cmin" | "cmax" | "tableoid"
                        )
                    {
                        let display_col = col.strip_prefix("\0>hidden:").unwrap_or(col.as_str());
                        return Err(MutationResult::conflict(format!(
                            "column \"{display_col}\" does not exist"
                        )));
                    }
                }
                Some(RelationOverlay::Dropped) => {
                    return Err(MutationResult::conflict(format!(
                        "relation \"{}\" does not exist",
                        rel_dep.relation
                    )));
                }
                None => {
                    if rel_dep.relation.schema == "pg_catalog" {
                        if !crate::_internal::model::builtin_routine::is_pg_catalog_relation_name_for_version(
                            &rel_dep.relation.name,
                            self.pg_version().num(),
                        ) {
                            return Err(MutationResult::conflict(format!(
                                "relation \"{}\" does not exist",
                                rel_dep.relation
                            )));
                        }
                    } else if self.baseline_covers_family_object(
                        &rel_dep.relation,
                        crate::_internal::db::cache::CatalogFamily::Relations,
                    )
                        && !crate::_internal::model::builtin_routine::is_pg_catalog_relation_name_for_version(
                            &rel_dep.relation.name,
                            self.pg_version().num(),
                        )
                    {
                        return Err(MutationResult::conflict(format!(
                            "relation \"{}\" does not exist",
                            rel_dep.relation
                        )));
                    }
                }
            }
        }
        for routine_ref in &deps.routines {
            let known = self.routine_call_reference_exists(&routine_ref.name);
            if !known
                && (routine_ref.name.schema == "pg_catalog"
                    || self.baseline_covers_family_object(
                        &routine_ref.name,
                        crate::_internal::db::cache::CatalogFamily::Routines,
                    ))
            {
                return Err(MutationResult::conflict(format!(
                    "function {}() does not exist",
                    routine_ref.name
                )));
            }
        }
        if !is_procedure {
            let outputs: Vec<_> = params
                .iter()
                .filter(|p| matches!(p.mode, ParamModeFact::Out | ParamModeFact::InOut))
                .collect();
            if outputs.len() <= 1 && !matches!(return_type, Some(RetTypeFact::Table(_))) {
                let declared_raw = if let Some(RetTypeFact::Scalar { ty, .. }) = return_type {
                    Some(ty.as_str())
                } else if outputs.len() == 1 {
                    Some(outputs[0].ty.as_str())
                } else {
                    None
                };
                if let Some(declared_ty) = declared_raw {
                    let canon_decl = self.unwrap_domain_to_canonical_type(declared_ty);
                    if !matches!(
                        canon_decl.as_str(),
                        "void"
                            | "record"
                            | "any"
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
                            | "trigger"
                            | "event_trigger"
                            | "internal"
                    ) {
                        let is_composite_return = !canon_decl.ends_with("[]")
                            && self
                                .resolve_type_reference(declared_ty)
                                .or_else(|| self.resolve_type_reference(&canon_decl))
                                .is_some_and(|type_id| {
                                    matches!(
                                        self.local.relations.get(&type_id),
                                        Some(RelationOverlay::Present(_))
                                    ) || matches!(
                                        self.local.types.get(&type_id),
                                        Some(TypeOverlay::Present(TypeState {
                                            kind: TypeKind::Composite { .. },
                                            ..
                                        }))
                                    )
                                });
                        if matches!(
                            deps.return_expr,
                            Some(
                                crate::_internal::analysis::mutations::RoutineReturnExprMutation::MultiColumn
                            )
                        ) && !is_composite_return
                        {
                            return Err(MutationResult::conflict(format!(
                                "return type mismatch in function declared to return {canon_decl}"
                            )));
                        }
                        if let Some(ref ret_expr) = deps.return_expr
                            && let Some(actual_raw) =
                                self.resolve_routine_return_expr_type(ret_expr, params)
                        {
                            let canon_actual = self.unwrap_domain_to_canonical_type(&actual_raw);
                            if !self
                                .local
                                .casts
                                .coerces_for_assignment(&canon_actual, &canon_decl)
                            {
                                return Err(MutationResult::conflict(format!(
                                    "return type mismatch in function declared to return {canon_decl}"
                                )));
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Records `RoutineUsesRelation`, `RoutineUsesRoutine`, and `RoutineUsesType` edges for a SQL-standard
    /// `BEGIN ATOMIC` routine body (string `AS $$...$$` bodies are validated at creation but do not create `pg_depend` edges).
    pub(in crate::_internal::analysis::state) fn record_routine_body_dependencies(
        &mut self,
        routine_id: &ObjectId,
        deps: &crate::_internal::analysis::mutations::RoutineBodyDependencies,
    ) {
        self.snapshot_graph_full();
        self.local.graph.retain_edges(|edge| {
            !(edge.dependent == *routine_id
                && matches!(
                    edge.kind,
                    DependencyKind::RoutineUsesRoutine { .. }
                        | DependencyKind::RoutineUsesType
                        | DependencyKind::RoutineUsesRelation { .. }
                ))
        });
        for rel_dep in &deps.relations {
            if let Some(ref col) = rel_dep.column
                && let Some(RelationOverlay::Present(rel)) =
                    self.local.relations.get(&rel_dep.relation)
                && rel.columns_complete
                && !rel.has_column(col)
            {
                continue;
            }
            self.local.graph.add_edge(DependencyEdge::new(
                routine_id.clone(),
                rel_dep.relation.clone(),
                DependencyKind::RoutineUsesRelation {
                    referenced_column: rel_dep.column.clone(),
                },
            ));
        }
        for routine in &deps.routines {
            if routine.name.inferred_schema && self.path_shadows(&routine.name.schema) {
                self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Statement);
            }
            let (referenced, unresolved_name) = match &routine.signature {
                Some(signature) => (signature.clone(), None),
                None => (routine.name.clone(), Some(routine.name.clone())),
            };
            self.local.graph.add_edge(DependencyEdge::new(
                routine_id.clone(),
                referenced,
                DependencyKind::RoutineUsesRoutine { unresolved_name },
            ));
        }
        for ty in &deps.types {
            self.local.graph.add_edge(DependencyEdge::new(
                routine_id.clone(),
                ty.clone(),
                DependencyKind::RoutineUsesType,
            ));
        }
    }

    /// Records `RoutineUsesType` and `RoutineUsesRoutine` dependency edges from an aggregate to its
    /// parameter types, state types (`STYPE`/`MSTYPE`), and callback functions (`SFUNC`, `FINALFUNC`, etc.).
    fn record_aggregate_dependencies(
        &mut self,
        aggregate: &CreateAggregateMutation,
        resolved_support_ids: &[(String, ObjectId)],
    ) {
        self.snapshot_graph_full();
        self.local.graph.retain_edges(|edge| {
            !(edge.dependent == aggregate.id
                && matches!(
                    edge.kind,
                    DependencyKind::RoutineUsesRoutine { .. }
                        | DependencyKind::RoutineUsesType
                        | DependencyKind::RoutineUsesRelation { .. }
                ))
        });
        for param in &aggregate.params {
            if let Some(type_id) = self.resolve_type_reference(param.ty.trim()) {
                self.local.graph.add_edge(DependencyEdge::new(
                    aggregate.id.clone(),
                    type_id,
                    DependencyKind::RoutineUsesType,
                ));
            }
        }
        for attr in &aggregate.definition {
            let key = attr.name.to_ascii_lowercase();
            if matches!(key.as_str(), "stype" | "stype1" | "mstype" | "basetype")
                && let Some(type_id) = self.resolve_type_reference(attr.value.trim())
            {
                self.local.graph.add_edge(DependencyEdge::new(
                    aggregate.id.clone(),
                    type_id,
                    DependencyKind::RoutineUsesType,
                ));
            }
        }
        for (_, routine_id) in resolved_support_ids {
            self.local.graph.add_edge(DependencyEdge::new(
                aggregate.id.clone(),
                routine_id.clone(),
                DependencyKind::RoutineUsesRoutine {
                    unresolved_name: None,
                },
            ));
        }
    }

    /// Validates and applies `ALTER ROUTINE`, dispatching across functions, procedures, and aggregates.
    pub(in crate::_internal::analysis::state) fn apply_alter_routine(
        &mut self,
        routine: &AlterRoutineMutation,
    ) -> MutationResult {
        if let Some(bare) = routine.id.name.strip_suffix("(\0ambiguous)") {
            return MutationResult::conflict(format!(
                "routine name \"{}.{}\" is not unique",
                routine.id.schema, bare
            ));
        }
        if let Some(bare) = routine.id.name.strip_suffix("(\0not_found)") {
            return MutationResult::conflict(format!(
                "could not find a routine named \"{}.{}\"",
                routine.id.schema, bare
            ));
        }
        match self.routine_lookup(&routine.id, |_| true) {
            RoutineLookup::Present => {}
            RoutineLookup::WrongKind => {
                return MutationResult::conflict(format!(
                    "routine '{}' does not exist",
                    routine.id
                ));
            }
            RoutineLookup::Tombstone | RoutineLookup::AuthoritativelyAbsent => {
                return MutationResult::conflict(format!(
                    "routine '{}' does not exist",
                    routine.id
                ));
            }
            RoutineLookup::Unknown if routine.id.schema == "pg_catalog" => {
                return self.apply_alter_function(&AlterFunctionMutation {
                    id: routine.id.clone(),
                    action: routine.action.clone(),
                });
            }
            RoutineLookup::Unknown => {
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
        }
        let Some(FunctionOverlay::Present(existing)) = self.local.functions.get(&routine.id) else {
            return self.unresolved(EvidenceCode::UnknownObjectState);
        };
        match existing.routine_kind {
            RoutineKind::Function | RoutineKind::Window => {
                self.apply_alter_function(&AlterFunctionMutation {
                    id: routine.id.clone(),
                    action: routine.action.clone(),
                })
            }
            RoutineKind::Procedure => self.apply_alter_procedure(&AlterProcedureMutation {
                id: routine.id.clone(),
                action: routine.action.clone(),
            }),
            RoutineKind::Aggregate => match &routine.action {
                AlterFunctionAction::OptionsChange(_) => {
                    MutationResult::conflict(format!("'{}' is an aggregate function", routine.id))
                }
                AlterFunctionAction::DependsOnExtension { extension } => {
                    self.apply_routine_depends_on_extension(&routine.id, extension, false)
                }
                AlterFunctionAction::NoDependsOnExtension { extension } => {
                    self.apply_routine_depends_on_extension(&routine.id, extension, true)
                }
                _ => self.apply_alter_aggregate(&AlterAggregateMutation {
                    id: routine.id.clone(),
                    action: routine.action.clone(),
                }),
            },
        }
    }

    /// Validates and applies `DROP ROUTINE`, dispatching across functions, procedures, and aggregates.
    pub(in crate::_internal::analysis::state) fn apply_drop_routine(
        &mut self,
        routine: &DropRoutineMutation,
    ) -> MutationResult {
        let target_ids_in_stmt: HashSet<ObjectId> = routine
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
        for signature in &routine.signatures {
            let signature_name = format!(
                "{}({})",
                signature.name.name.resolve(),
                signature.params.join(",")
            );
            let schema = self.resolve_function_schema(&signature.name, &signature_name);
            let id = ObjectId::new(schema, signature_name);
            if let Some(bare) = id.name.strip_suffix("(\0ambiguous)") {
                return MutationResult::conflict(format!(
                    "routine name \"{}.{}\" is not unique",
                    id.schema, bare
                ));
            }
            if let Some(bare) = id.name.strip_suffix("(\0not_found)") {
                if routine.if_exists {
                    continue;
                }
                return MutationResult::conflict(format!(
                    "could not find a routine named \"{}.{}\"",
                    id.schema, bare
                ));
            }
            if let Some(result) = self.extension_member_drop_conflict(
                crate::_internal::model::extension::ExtensionMemberKind::Routine,
                &id,
                "routine",
            ) {
                return result;
            }
            match self.routine_lookup(&id, |_| true) {
                RoutineLookup::WrongKind => {
                    return MutationResult::conflict(format!("routine '{}' does not exist", id));
                }
                RoutineLookup::Tombstone | RoutineLookup::AuthoritativelyAbsent
                    if routine.if_exists => {}
                RoutineLookup::Tombstone | RoutineLookup::AuthoritativelyAbsent => {
                    return MutationResult::conflict(format!("routine '{}' does not exist", id));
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
                        if !routine.cascade {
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
                            (function_id == &id
                                && !self.co_dropped_objects.contains(&edge.dependent))
                            .then(|| (edge.dependent.clone(), edge.referenced.clone()))
                        })
                        .collect();
                    if !dependent_triggers.is_empty() && !routine.cascade {
                        return MutationResult::conflict(format!(
                            "function '{}' still has dependent triggers; use CASCADE",
                            id
                        ));
                    }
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
                    if !dependent_views.is_empty() && !routine.cascade {
                        let definite = dependent_views.iter().find(|(_, unresolved_name)| {
                            unresolved_name
                                .as_ref()
                                .is_none_or(|name| self.routine_overloads_under(name).count() <= 1)
                        });
                        if let Some((view, _)) = definite {
                            return MutationResult::conflict(format!(
                                "routine '{}' is required by view '{}'; use CASCADE",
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
                    if !dependent_routines.is_empty() && !routine.cascade {
                        return MutationResult::conflict(format!(
                            "routine '{}' is required by routine '{}'; use CASCADE",
                            id, dependent_routines[0]
                        ));
                    }
                    if !routine.cascade
                        && let Some((idx_id, ambiguous)) =
                            self.index_depending_on_function_checked(&id)
                    {
                        if ambiguous {
                            self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Statement);
                        } else {
                            return MutationResult::conflict(format!(
                                "cannot drop routine '{}' because index '{}' depends on it; use CASCADE",
                                id, idx_id
                            ));
                        }
                    }
                    let dependent_casts = self.local.casts.casts_using_function(&id);
                    if !dependent_casts.is_empty() && !routine.cascade {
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
                    if !dependent_stats.is_empty() && !routine.cascade {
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
                                Some(RelationOverlay::Present(rel)) => {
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
                    if !dependent_col_defaults.is_empty() && !routine.cascade {
                        return MutationResult::conflict(format!(
                            "cannot drop routine {} because default value for column {} of table {} depends on it; use CASCADE",
                            id, dependent_col_defaults[0].1, dependent_col_defaults[0].0
                        ));
                    }
                    if !routine.cascade
                        && let Some(conflict) =
                            self.check_routine_extensibility_dependents(&id, "routine")
                    {
                        return conflict;
                    }
                    if !targets.iter().any(|(existing, _, _)| existing == &id) {
                        targets.push((id, dependent_triggers, dependent_views));
                    }
                }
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
        let dropped_ids: HashSet<ObjectId> = targets.iter().map(|(id, _, _)| id.clone()).collect();
        let mut surviving_reference = false;
        for (id, dependent_triggers, dependent_views) in &targets {
            if routine.cascade {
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
        MutationResult::Applied
    }

    pub(in crate::_internal::analysis::state) fn function_option_unmodeled(
        option: &FuncOptionFact,
    ) -> bool {
        !matches!(
            option,
            FuncOptionFact::Language(_)
                | FuncOptionFact::Volatility(_)
                | FuncOptionFact::Security(_)
                | FuncOptionFact::Strict(_)
                | FuncOptionFact::Leakproof(_)
                | FuncOptionFact::Parallel(_)
                | FuncOptionFact::Cost(_)
                | FuncOptionFact::Rows(_)
                | FuncOptionFact::Set { .. }
                | FuncOptionFact::Reset(_)
                | FuncOptionFact::Support(_)
                | FuncOptionFact::As { .. }
                | FuncOptionFact::Window
        )
    }
}
