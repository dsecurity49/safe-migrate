//! Routine catalog model ([`FunctionState`], [`FunctionOverlay`], [`RoutineKind`], [`RoutineParameter`]).

use crate::_internal::ast::identifiers::ObjectId;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) enum Volatility {
    Volatile,
    Stable,
    Immutable,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) enum SecurityMode {
    Invoker,
    Definer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub(crate) enum RoutineKind {
    #[default]
    Function,
    Procedure,
    Aggregate,
    Window,
}

/// One `pg_proc.proargmodes` entry: how a parameter is passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub(crate) enum ParameterMode {
    #[default]
    In,
    Out,
    InOut,
    Variadic,
    /// A `RETURNS TABLE` column, which `proargmodes` spells `t`.
    Table,
}

impl ParameterMode {
    /// Whether the parameter is part of the call signature, which is what
    /// `proargtypes` and `get_func_input_arg_names` collect: `IN`, `INOUT`,
    /// and `VARIADIC`. A `TABLE` column is output only.
    pub(crate) const fn is_input(self) -> bool {
        matches!(self, Self::In | Self::InOut | Self::Variadic)
    }

    /// Whether the parameter contributes a column to the result row, which is
    /// what `build_function_result_tupdesc` collects: `OUT`, `INOUT`, and
    /// `TABLE`.
    pub(crate) const fn is_output(self) -> bool {
        matches!(self, Self::Out | Self::InOut | Self::Table)
    }

    #[cfg(feature = "sync")]
    pub(crate) fn from_pg(code: &str) -> Option<Self> {
        Some(match code {
            "i" => Self::In,
            "o" => Self::Out,
            "b" => Self::InOut,
            "v" => Self::Variadic,
            "t" => Self::Table,
            _ => return None,
        })
    }
}

/// One declared parameter, holding the `pg_proc` columns that describe it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct RoutineParameter {
    pub name: Option<String>,
    pub mode: ParameterMode,
    pub ty: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct FunctionState {
    pub id: ObjectId,
    pub routine_kind: RoutineKind,
    pub arg_types: Vec<String>,
    /// Derived from `arg_types` when a cache enters analysis. Keeping it out
    /// of the cache preserves the stable binary representation.
    #[serde(skip)]
    pub arg_type_ids: Vec<Option<ObjectId>>,
    pub return_type: String,
    /// `pg_proc.proretset`: `RETURNS SETOF`. PostgreSQL refuses a replacement
    /// that changes it, so it must not be folded into the rendered type.
    pub returns_set: bool,
    /// Every declared parameter as `pg_proc` records it, including `OUT`.
    /// `arg_types` holds only the input signature, so the two are read
    /// together: `arg_types` is this list restricted to input parameters.
    pub parameters: Vec<RoutineParameter>,
    /// `pg_proc.pronargdefaults`. A replacement may add defaults but never
    /// remove one.
    pub default_count: u32,

    /// Derived from `return_type` when a cache enters analysis. Keeping it out
    /// of the cache preserves the stable binary representation.
    #[serde(skip)]
    pub return_type_id: Option<ObjectId>,
    pub volatility: Volatility,
    pub language: String,
    pub security: SecurityMode,
    /// Set when `pg_depend` records an internal (`deptype = 'i'`) dependency on
    /// a type, which is how PostgreSQL marks the range constructors it creates
    /// for a range type. The type owns them: dropping the type drops them, and
    /// PostgreSQL refuses to drop them while the type exists.
    pub internal_type_owner: Option<ObjectId>,
    /// `pg_aggregate` facts. `None` for every non-aggregate routine.
    pub aggregate: Option<crate::_internal::model::aggregate::AggregateMetadata>,
    pub owner: Option<ObjectId>,
    pub dependent_extensions: std::collections::BTreeSet<String>,
    pub support_function: Option<ObjectId>,
    /// `pg_proc.proconfig`: per-routine GUC overrides in `"param=value"` form.
    #[serde(default)]
    pub config: Vec<String>,
}

impl FunctionState {
    pub(crate) fn bare_name(&self) -> &str {
        let rendered_args: Vec<String> = (0..self.arg_types.len())
            .map(|i| {
                self.arg_type_ids
                    .get(i)
                    .and_then(|id| id.as_ref())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| self.arg_types[i].clone())
            })
            .collect();
        let suffix = format!("({})", rendered_args.join(","));
        if let Some(bare) = self.id.name.strip_suffix(&suffix) {
            return bare;
        }
        let raw_suffix = format!("({})", self.arg_types.join(","));
        if let Some(bare) = self.id.name.strip_suffix(&raw_suffix) {
            return bare;
        }
        crate::_internal::analysis::graph::DependencyGraph::split_routine_signature(&self.id).1
    }

    pub(crate) fn signature_arg_identities(&self) -> Vec<String> {
        let bare = self.bare_name();
        if let Some(inner) = self
            .id
            .name
            .strip_prefix(bare)
            .and_then(|s| s.strip_prefix('('))
            .and_then(|s| s.strip_suffix(')'))
        {
            if inner.is_empty() {
                return Vec::new();
            }
            // Split signature arguments on top-level commas while preserving commas
            // inside double-quoted type identifiers (e.g. `public."x, y"`).
            let mut out = Vec::new();
            let mut start = 0usize;
            let mut in_quotes = false;
            let bytes = inner.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                match bytes[i] {
                    b'"' => {
                        if in_quotes && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                            i += 1;
                        } else {
                            in_quotes = !in_quotes;
                        }
                    }
                    b',' if !in_quotes => {
                        out.push(inner[start..i].trim().to_string());
                        start = i + 1;
                    }
                    _ => {}
                }
                i += 1;
            }
            out.push(inner[start..].trim().to_string());
            out
        } else {
            self.arg_types.clone()
        }
    }

    pub(crate) fn effective_return_type(&self) -> &str {
        if !self.return_type.is_empty() {
            return &self.return_type;
        }
        let mut outputs = self.parameters.iter().filter(|p| p.mode.is_output());
        let Some(first) = outputs.next() else {
            return "void";
        };
        if outputs.next().is_some() {
            "record"
        } else {
            &first.ty
        }
    }

    /// A routine that declares `arg_types` as unnamed inputs and carries the
    /// catalog defaults for everything else. Deriving `parameters` here keeps
    /// the two from disagreeing about which parameters are inputs.
    #[cfg(test)]
    pub(crate) fn with_inputs(
        id: ObjectId,
        routine_kind: RoutineKind,
        arg_types: Vec<String>,
    ) -> Self {
        let parameters = arg_types
            .iter()
            .map(|ty| RoutineParameter {
                name: None,
                mode: ParameterMode::In,
                ty: ty.clone(),
            })
            .collect();
        let aggregate = (routine_kind == RoutineKind::Aggregate).then(|| {
            crate::_internal::model::aggregate::AggregateMetadata::normal(arg_types.len())
        });
        Self {
            id,
            routine_kind,
            arg_types,
            arg_type_ids: Vec::new(),
            return_type: String::new(),
            returns_set: false,
            parameters,
            default_count: 0,
            return_type_id: None,
            volatility: Volatility::Volatile,
            language: "sql".to_string(),
            security: SecurityMode::Invoker,
            internal_type_owner: None,
            aggregate,
            owner: None,
            dependent_extensions: std::collections::BTreeSet::new(),
            support_function: None,
            config: Vec::new(),
        }
    }

    /// Return the configured `search_path` value from `pg_proc.proconfig`, if pinned.
    pub(crate) fn search_path_config(&self) -> Option<&str> {
        self.config.iter().rev().find_map(|entry| {
            let (key, val) = entry.split_once('=')?;
            key.trim()
                .eq_ignore_ascii_case("search_path")
                .then_some(val)
        })
    }

    /// Apply `SET` / `RESET` routine configuration options into `self.config`.
    pub(crate) fn apply_config_options(
        &mut self,
        options: &[crate::_internal::analysis::facts::FuncOptionFact],
        session_search_path: &str,
    ) {
        use crate::_internal::analysis::facts::FuncOptionFact;
        for option in options {
            match option {
                FuncOptionFact::Set {
                    name,
                    value,
                    from_current_or_default,
                    is_default,
                } => {
                    let key_lower = name.trim().to_ascii_lowercase();
                    self.config.retain(|entry| {
                        entry
                            .split_once('=')
                            .is_none_or(|(k, _)| !k.trim().eq_ignore_ascii_case(&key_lower))
                    });
                    if !*is_default {
                        let rendered_val = if *from_current_or_default {
                            if key_lower == "search_path" {
                                session_search_path.to_string()
                            } else {
                                String::new()
                            }
                        } else {
                            value.clone().unwrap_or_default()
                        };
                        self.config.push(format!("{key_lower}={rendered_val}"));
                    }
                }
                FuncOptionFact::Reset(name) => {
                    if name.trim().eq_ignore_ascii_case("all") {
                        self.config.clear();
                    } else {
                        let key_lower = name.trim().to_ascii_lowercase();
                        self.config.retain(|entry| {
                            entry
                                .split_once('=')
                                .is_none_or(|(k, _)| !k.trim().eq_ignore_ascii_case(&key_lower))
                        });
                    }
                }
                _ => {}
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)] // Overlay transitions stay allocation-free in the hot state path.
pub(crate) enum FunctionOverlay {
    Present(FunctionState),
    Dropped,
}
