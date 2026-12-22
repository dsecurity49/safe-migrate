//! State transitions for PostgreSQL extensibility DDL:
//! procedural languages, transforms, operators, operator classes/families,
//! collations, conversions, and text search objects.

mod collations;
mod languages;
mod operators;
mod text_search;

use crate::_internal::analysis::facts::OperatorSigFact;
use crate::_internal::analysis::state::{AnalysisState, SearchPathEntry};
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::db::cache::OperatorKey;
impl AnalysisState {
    pub(super) fn ts_catalog_authoritative(&self) -> bool {
        self.local.ts_parsers_authoritative
            && self.local.ts_templates_authoritative
            && self.local.ts_dicts_authoritative
            && self.local.ts_configs_authoritative
    }

    pub(super) fn resolve_extensibility_object_id(
        &self,
        qn: &crate::_internal::ast::identifiers::QualifiedName,
    ) -> ObjectId {
        let schema = qn
            .schema
            .as_ref()
            .map(|s| s.resolve())
            .unwrap_or_else(|| self.creation_schema().unwrap_or("public").to_string());
        ObjectId::new(schema, qn.name.resolve())
    }

    pub(super) fn normalize_ident_str(raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
            trimmed[1..trimmed.len() - 1].replace("\"\"", "\"")
        } else {
            trimmed.to_ascii_lowercase()
        }
    }

    pub(super) fn resolve_extensibility_type_id(&self, raw_ty: &str) -> ObjectId {
        let trimmed = raw_ty.trim();
        if let Some((s, n)) = trimmed.split_once('.') {
            ObjectId::new(Self::normalize_ident_str(s), Self::normalize_ident_str(n))
        } else {
            let norm = Self::normalize_ident_str(trimmed);
            let schema = self
                .resolve_type_reference(&norm)
                .map(|id| id.schema)
                .unwrap_or_else(|| "pg_catalog".to_string());
            ObjectId::new(schema, norm)
        }
    }

    pub(super) fn normalize_op_arg_type(raw: Option<&str>) -> Option<String> {
        let s = raw?.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("none") {
            return None;
        }
        let lower = s.to_ascii_lowercase();
        let (base, array_suffix) = if let Some(stripped) = lower.strip_suffix("[]") {
            (stripped.trim(), "[]")
        } else {
            (lower.as_str(), "")
        };
        let unqualified = base.strip_prefix("pg_catalog.").unwrap_or(base);
        let canonical = match unqualified {
            "int" | "int4" => "integer",
            "int2" => "smallint",
            "int8" => "bigint",
            "bool" => "boolean",
            "float4" => "real",
            "float8" => "double precision",
            "varchar" => "character varying",
            "char" | "bpchar" => "character",
            "decimal" => "numeric",
            "timestamptz" => "timestamp with time zone",
            "timestamp" => "timestamp without time zone",
            "timetz" => "time with time zone",
            "time" => "time without time zone",
            "varbit" => "bit varying",
            other => other,
        };
        Some(format!("{canonical}{array_suffix}"))
    }

    pub(super) fn lookup_opfamily_id(
        &self,
        qn: &crate::_internal::ast::identifiers::QualifiedName,
        method: &str,
    ) -> ObjectId {
        if let Some(ref s) = qn.schema {
            return ObjectId::new(s.resolve(), qn.name.resolve());
        }
        let name = qn.name.resolve();
        for entry in &self.local.search_path {
            if let SearchPathEntry::Schema(schema) = entry
                && self.local.opfamilies.contains_key(&(
                    schema.clone(),
                    name.clone(),
                    method.to_string(),
                ))
            {
                return ObjectId::new(schema.clone(), name);
            }
        }
        self.resolve_extensibility_object_id(qn)
    }

    pub(super) fn lookup_opclass_id(
        &self,
        qn: &crate::_internal::ast::identifiers::QualifiedName,
        method: &str,
    ) -> ObjectId {
        if let Some(ref s) = qn.schema {
            return ObjectId::new(s.resolve(), qn.name.resolve());
        }
        let name = qn.name.resolve();
        for entry in &self.local.search_path {
            if let SearchPathEntry::Schema(schema) = entry
                && self.local.opclasses.has(schema, &name, method)
            {
                return ObjectId::new(schema.clone(), name);
            }
        }
        self.resolve_extensibility_object_id(qn)
    }

    pub(super) fn lookup_collation_id(
        &self,
        qn: &crate::_internal::ast::identifiers::QualifiedName,
    ) -> ObjectId {
        if let Some(ref s) = qn.schema {
            return ObjectId::new(s.resolve(), qn.name.resolve());
        }
        let written = crate::_internal::model::index::WrittenName {
            schema: None,
            name: qn.name.resolve(),
        };
        if let Some(resolved) = self
            .local
            .collations
            .resolve(&written, &self.local.search_path)
        {
            return ObjectId::new(resolved.schema, resolved.name);
        }
        self.resolve_extensibility_object_id(qn)
    }

    pub(super) fn lookup_conversion_id(
        &self,
        qn: &crate::_internal::ast::identifiers::QualifiedName,
    ) -> ObjectId {
        if let Some(ref s) = qn.schema {
            return ObjectId::new(s.resolve(), qn.name.resolve());
        }
        let name = qn.name.resolve();
        for entry in &self.local.search_path {
            if let SearchPathEntry::Schema(schema) = entry {
                let id = ObjectId::new(schema.clone(), name.clone());
                if self.local.conversions.contains_key(&id) {
                    return id;
                }
            }
        }
        self.resolve_extensibility_object_id(qn)
    }

    pub(super) fn operator_key_from_sig(&self, sig: &OperatorSigFact) -> OperatorKey {
        let id = self.resolve_extensibility_object_id(&sig.name);
        (
            id.schema,
            id.name,
            Self::normalize_op_arg_type(sig.left_type.as_deref()),
            Self::normalize_op_arg_type(sig.right_type.as_deref()),
        )
    }

    pub(super) fn lookup_operator_key(&self, sig: &OperatorSigFact) -> Option<OperatorKey> {
        let key = self.operator_key_from_sig(sig);
        if self.local.operators.contains_key(&key) {
            return Some(key);
        }
        if sig.name.schema.is_none() {
            let name = sig.name.name.resolve();
            let left = Self::normalize_op_arg_type(sig.left_type.as_deref());
            let right = Self::normalize_op_arg_type(sig.right_type.as_deref());
            for entry in &self.local.search_path {
                if let SearchPathEntry::Schema(schema) = entry {
                    let candidate = (
                        schema.to_string(),
                        name.clone(),
                        left.clone(),
                        right.clone(),
                    );
                    if self.local.operators.contains_key(&candidate) {
                        return Some(candidate);
                    }
                }
            }
        }
        None
    }

    // ── Languages ─────────────────────────────────────────────────────────

    pub(super) fn schema_has_extensibility_objects(&self, schemas: &[String]) -> bool {
        self.local
            .operators
            .keys()
            .any(|(s, _, _, _)| schemas.contains(s))
            || self
                .local
                .opfamilies
                .keys()
                .any(|(s, _, _)| schemas.contains(s))
            || schemas
                .iter()
                .any(|s| self.local.opclasses.has_in_schema(s))
            || self
                .local
                .conversions
                .keys()
                .any(|id| schemas.contains(&id.schema))
            || self
                .local
                .ts_parsers
                .keys()
                .any(|id| schemas.contains(&id.schema))
            || self
                .local
                .ts_templates
                .keys()
                .any(|id| schemas.contains(&id.schema))
            || self
                .local
                .ts_dicts
                .keys()
                .any(|id| schemas.contains(&id.schema))
            || self
                .local
                .ts_configs
                .keys()
                .any(|id| schemas.contains(&id.schema))
    }

    pub(super) fn drop_extensibility_in_schema(&mut self, schema: &str) {
        if self
            .local
            .transforms
            .keys()
            .any(|(ty, _)| ty.schema == schema)
        {
            self.snapshot_transforms();
            self.local
                .transforms
                .retain(|(ty, _), _| ty.schema != schema);
        }
        if self.local.operators.keys().any(|(s, _, _, _)| s == schema) {
            self.snapshot_operators();
            self.local.operators.retain(|(s, _, _, _), _| s != schema);
        }
        if self
            .local
            .view_operator_deps
            .iter()
            .any(|(v, ops)| v.schema == schema || ops.iter().any(|(s, _, _, _)| s == schema))
        {
            self.snapshot_view_operator_deps();
            self.local.view_operator_deps.retain(|v, ops| {
                if v.schema == schema {
                    return false;
                }
                ops.retain(|(s, _, _, _)| s != schema);
                !ops.is_empty()
            });
        }
        if self.local.opfamilies.keys().any(|(s, _, _)| s == schema) {
            self.snapshot_opfamilies();
            self.local.opfamilies.retain(|(s, _, _), _| s != schema);
        }
        if self.local.opclasses.has_in_schema(schema) {
            self.snapshot_opclasses();
            self.local.opclasses = self.local.opclasses.drop_in_schema(schema);
        }
        self.snapshot_collations();
        self.local.collations = self.local.collations.drop_in_schema(schema);
        if self.local.conversions.keys().any(|id| id.schema == schema) {
            self.snapshot_conversions();
            self.local.conversions.retain(|id, _| id.schema != schema);
        }
        if self.local.ts_configs.keys().any(|id| id.schema == schema) {
            self.snapshot_ts_configs();
            self.local.ts_configs.retain(|id, _| id.schema != schema);
        }
        if self.local.ts_dicts.keys().any(|id| id.schema == schema) {
            self.snapshot_ts_dicts();
            self.local.ts_dicts.retain(|id, _| id.schema != schema);
        }
        if self.local.ts_templates.keys().any(|id| id.schema == schema) {
            self.snapshot_ts_templates();
            self.local.ts_templates.retain(|id, _| id.schema != schema);
        }
        if self.local.ts_parsers.keys().any(|id| id.schema == schema) {
            self.snapshot_ts_parsers();
            self.local.ts_parsers.retain(|id, _| id.schema != schema);
        }
    }

    pub(super) fn remap_extensibility_schema(&mut self, old_name: &str, new_name: &str) {
        self.local.opclasses = self.local.opclasses.remap_schema(old_name, new_name);
        self.local.transforms = std::mem::take(&mut self.local.transforms)
            .into_iter()
            .map(|((mut ty, lang), mut entry)| {
                if ty.schema == old_name {
                    ty.schema = new_name.to_string();
                }
                if entry.type_id.schema == old_name {
                    entry.type_id.schema = new_name.to_string();
                }
                if let Some(ref mut id) = entry.from_sql
                    && id.schema == old_name
                {
                    id.schema = new_name.to_string();
                }
                if let Some(ref mut id) = entry.to_sql
                    && id.schema == old_name
                {
                    id.schema = new_name.to_string();
                }
                ((ty, lang), entry)
            })
            .collect();
        self.local.operators = std::mem::take(&mut self.local.operators)
            .into_iter()
            .map(|((mut s, n, l, r), mut entry)| {
                if s == old_name {
                    s = new_name.to_string();
                    entry.schema = new_name.to_string();
                }
                if let Some(ref mut proc_id) = entry.procedure
                    && proc_id.schema == old_name
                {
                    proc_id.schema = new_name.to_string();
                }
                ((s, n, l, r), entry)
            })
            .collect();
        self.local.view_operator_deps = std::mem::take(&mut self.local.view_operator_deps)
            .into_iter()
            .map(|(mut view_id, mut ops)| {
                if view_id.schema == old_name {
                    view_id.schema = new_name.to_string();
                }
                for (s, _, _, _) in &mut ops {
                    if s == old_name {
                        *s = new_name.to_string();
                    }
                }
                (view_id, ops)
            })
            .collect();
        self.local.opfamilies = std::mem::take(&mut self.local.opfamilies)
            .into_iter()
            .map(|((mut s, n, m), mut entry)| {
                if s == old_name {
                    s = new_name.to_string();
                    entry.schema = new_name.to_string();
                }
                ((s, n, m), entry)
            })
            .collect();
        self.local.conversions = std::mem::take(&mut self.local.conversions)
            .into_iter()
            .map(|(mut id, mut entry)| {
                if id.schema == old_name {
                    id.schema = new_name.to_string();
                    entry.schema = new_name.to_string();
                }
                if let Some(ref mut fn_id) = entry.function
                    && fn_id.schema == old_name
                {
                    fn_id.schema = new_name.to_string();
                }
                (id, entry)
            })
            .collect();
        self.local.ts_parsers = std::mem::take(&mut self.local.ts_parsers)
            .into_iter()
            .map(|(mut id, mut entry)| {
                if id.schema == old_name {
                    id.schema = new_name.to_string();
                    entry.schema = new_name.to_string();
                }
                (id, entry)
            })
            .collect();
        self.local.ts_templates = std::mem::take(&mut self.local.ts_templates)
            .into_iter()
            .map(|(mut id, mut entry)| {
                if id.schema == old_name {
                    id.schema = new_name.to_string();
                    entry.schema = new_name.to_string();
                }
                (id, entry)
            })
            .collect();
        self.local.ts_dicts = std::mem::take(&mut self.local.ts_dicts)
            .into_iter()
            .map(|(mut id, mut entry)| {
                if id.schema == old_name {
                    id.schema = new_name.to_string();
                    entry.schema = new_name.to_string();
                }
                if entry.template.schema == old_name {
                    entry.template.schema = new_name.to_string();
                }
                (id, entry)
            })
            .collect();
        self.local.ts_configs = std::mem::take(&mut self.local.ts_configs)
            .into_iter()
            .map(|(mut id, mut entry)| {
                if id.schema == old_name {
                    id.schema = new_name.to_string();
                    entry.schema = new_name.to_string();
                }
                if entry.parser.schema == old_name {
                    entry.parser.schema = new_name.to_string();
                }
                for d in &mut entry.dictionaries {
                    if d.schema == old_name {
                        d.schema = new_name.to_string();
                    }
                }
                (id, entry)
            })
            .collect();
    }
}
