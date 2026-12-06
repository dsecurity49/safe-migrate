//! PostgreSQL's cast catalogue (`pg_cast`), covering implicit, assignment,
//! and explicit casts alongside their coercion methods and function
//! dependencies.

use crate::_internal::analysis::facts::CastContextFact;
use crate::_internal::ast::identifiers::ObjectId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum CastEntryMethod {
    WithFunction(Option<ObjectId>),
    WithoutFunction,
    WithInout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CastEntry {
    pub source: String,
    pub target: String,
    pub context: CastContextFact,
    pub method: CastEntryMethod,
}

/// Casts among built-in and user-defined types, keyed by canonical type spelling.
///
/// The base `DbCache` V12 payload serializes `implicit` so `12.0` caches decode
/// unchanged, while `DbCacheVersioned::V12_1` persists the full typed `entries`
/// map inside `CacheExtensionV12_1` without string-packing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CastCatalogue {
    implicit: BTreeMap<String, BTreeSet<String>>,
    #[serde(skip)]
    entries: BTreeMap<(String, String), CastEntry>,
    #[serde(skip)]
    cast_dependencies: BTreeMap<(String, String), Vec<(String, String)>>,
    #[serde(skip)]
    full_coverage: bool,
}

impl CastCatalogue {
    #[cfg(test)]
    pub(crate) fn new(edges: impl IntoIterator<Item = (String, String)>) -> Self {
        let mut catalogue = Self {
            full_coverage: true,
            ..Self::default()
        };
        for (source, target) in edges {
            catalogue.insert_cast(CastEntry {
                source,
                target,
                context: CastContextFact::Implicit,
                method: CastEntryMethod::WithoutFunction,
            });
        }
        catalogue
    }

    pub(crate) fn from_entries(entries: impl IntoIterator<Item = CastEntry>) -> Self {
        let mut catalogue = Self {
            full_coverage: true,
            ..Self::default()
        };
        for entry in entries {
            catalogue.insert_cast(entry);
        }
        catalogue
    }

    pub(crate) fn entries(&self) -> Vec<CastEntry> {
        self.entries.values().cloned().collect()
    }

    /// True when the catalogue carries the full `pg_cast` entry map (from a
    /// V12.1+ cache or the static fallback), rather than a legacy V12.0 cache
    /// that recorded only `implicit` casts.
    pub(crate) fn has_full_cast_coverage(&self) -> bool {
        self.full_coverage
    }

    pub(crate) fn clear_full_cast_coverage(&mut self) {
        self.full_coverage = false;
        self.entries.clear();
    }

    pub(crate) fn hydrate_extension_entries(&mut self, entries: Vec<CastEntry>) {
        self.entries.clear();
        self.full_coverage = true;
        for entry in entries {
            self.insert_cast(entry);
        }
    }

    /// Validate that V12.1 extension entries agree with the base `implicit` map
    /// before hydrating them into the catalogue.
    pub(crate) fn validate_and_hydrate_extension_entries(
        &mut self,
        entries: Vec<CastEntry>,
    ) -> Result<(), String> {
        let mut derived_implicit: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut seen_pairs = BTreeSet::new();
        for entry in &entries {
            if entry.source.trim().is_empty() || entry.target.trim().is_empty() {
                return Err("cast cache entry contains an empty source or target type".to_string());
            }
            if !seen_pairs.insert((entry.source.clone(), entry.target.clone())) {
                return Err(format!(
                    "cast cache extension contains duplicate cast ({} AS {})",
                    entry.source, entry.target
                ));
            }
            if let CastEntryMethod::WithFunction(Some(func_id)) = &entry.method
                && (func_id.schema.is_empty() || func_id.name.is_empty() || func_id.inferred_schema)
            {
                return Err(format!(
                    "cast cache entry ({} AS {}) has invalid cast function identity '{}'",
                    entry.source, entry.target, func_id
                ));
            }
            if entry.context == CastContextFact::Implicit {
                derived_implicit
                    .entry(entry.source.clone())
                    .or_default()
                    .insert(entry.target.clone());
            }
        }
        if derived_implicit != self.implicit {
            return Err(
                "cache V12.1 cast extension disagrees with base implicit cast catalogue"
                    .to_string(),
            );
        }
        self.hydrate_extension_entries(entries);
        Ok(())
    }

    /// Validates that all cast entries in the catalogue have non-empty type identities and consistent implicit/assignment sets.
    pub(crate) fn validate_invariants(&self) -> Result<(), String> {
        for (source, targets) in &self.implicit {
            if source.trim().is_empty() || targets.is_empty() {
                return Err(
                    "cast cache contains an empty implicit cast source or target set".into(),
                );
            }
            if targets.iter().any(|t| t.trim().is_empty()) {
                return Err(format!(
                    "cast cache source '{source}' contains an empty implicit target type"
                ));
            }
        }
        if self.full_coverage {
            let mut derived_implicit: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for ((src, dst), entry) in &self.entries {
                if src.trim().is_empty()
                    || dst.trim().is_empty()
                    || src != &entry.source
                    || dst != &entry.target
                {
                    return Err("cast cache contains an inconsistent full-coverage entry".into());
                }
                if entry.context == CastContextFact::Implicit {
                    derived_implicit
                        .entry(entry.source.clone())
                        .or_default()
                        .insert(entry.target.clone());
                }
            }
            if derived_implicit != self.implicit {
                return Err(
                    "cast cache full-coverage entries disagree with base implicit casts".into(),
                );
            }
        }
        Ok(())
    }

    /// The generated static table, used only on the `--no-cache` path.
    #[cfg(test)]
    pub(crate) fn fallback() -> Self {
        super::cast_fallback::catalogue()
    }

    pub(crate) fn fallback_for_version(pg_version_num: Option<u32>) -> Self {
        super::cast_fallback::catalogue_for_version(pg_version_num)
    }

    /// Whether a value of type `from` coerces to `to` without an explicit cast.
    pub(crate) fn coerces_implicitly(&self, from: &str, to: &str) -> bool {
        from == to
            || self
                .implicit
                .get(from)
                .is_some_and(|targets| targets.contains(to))
    }

    /// Whether `from` coerces to `to` under PostgreSQL `COERCION_ASSIGNMENT`
    /// rules (used by `RETURN` and SQL function output checking).
    pub(crate) fn coerces_for_assignment(&self, from: &str, to: &str) -> bool {
        if self.coerces_implicitly(from, to) {
            return true;
        }
        if let Some(entry) = self.entries.get(&(from.to_string(), to.to_string())) {
            return matches!(
                entry.context,
                CastContextFact::Implicit | CastContextFact::Assignment
            );
        }
        if let (Some(from_elem), Some(to_elem)) = (from.strip_suffix("[]"), to.strip_suffix("[]")) {
            return self.coerces_for_assignment(from_elem, to_elem);
        }
        // PostgreSQL's `find_coercion_pathway` permits assignment coercion via
        // I/O (`CoerceViaIO`) when the target is in `TYPCATEGORY_STRING`.
        matches!(to, "text" | "character varying" | "character" | "name")
    }

    pub(crate) fn has_entry(&self, from: &str, to: &str) -> bool {
        self.entries
            .contains_key(&(from.to_string(), to.to_string()))
    }

    /// Whether any cast (`IMPLICIT`, `AS ASSIGNMENT`, or explicit) is recorded
    /// from `from` to `to`.
    pub(crate) fn has_cast(&self, from: &str, to: &str) -> bool {
        self.has_entry(from, to)
            || self
                .implicit
                .get(from)
                .is_some_and(|targets| targets.contains(to))
    }

    /// Whether two types are binary-coercible (`castcontext = 'i'` and
    /// `castmethod = 'b'`, or identical types).
    pub(crate) fn is_binary_coercible(&self, from: &str, to: &str) -> bool {
        if from == to {
            return true;
        }
        if let Some(entry) = self.entries.get(&(from.to_string(), to.to_string())) {
            return entry.context == CastContextFact::Implicit
                && entry.method == CastEntryMethod::WithoutFunction;
        }
        !self.full_coverage && super::cast_fallback::is_builtin_binary_coercible(from, to)
    }

    pub(crate) fn insert_cast(&mut self, entry: CastEntry) {
        self.remove_cast(&entry.source, &entry.target);
        if entry.context == CastContextFact::Implicit {
            self.implicit
                .entry(entry.source.clone())
                .or_default()
                .insert(entry.target.clone());
        }
        self.entries
            .insert((entry.source.clone(), entry.target.clone()), entry);
    }

    pub(crate) fn remove_cast(&mut self, from: &str, to: &str) -> bool {
        let mut removed = false;
        if let Some(targets) = self.implicit.get_mut(from) {
            if targets.remove(to) {
                removed = true;
            }
            if targets.is_empty() {
                self.implicit.remove(from);
            }
        }
        let key = (from.to_string(), to.to_string());
        if self.entries.remove(&key).is_some() {
            removed = true;
        }
        self.cast_dependencies.remove(&key);
        removed
    }

    pub(crate) fn set_cast_dependencies(
        &mut self,
        source: &str,
        target: &str,
        deps: Vec<(String, String)>,
    ) {
        let key = (source.to_string(), target.to_string());
        if deps.is_empty() {
            self.cast_dependencies.remove(&key);
        } else {
            self.cast_dependencies.insert(key, deps);
        }
    }

    pub(crate) fn dependent_casts(&self, source: &str, target: &str) -> Vec<(String, String)> {
        let target_pair = (source.to_string(), target.to_string());
        self.cast_dependencies
            .iter()
            .filter(|(dep_pair, reqs)| {
                *dep_pair != &target_pair
                    && self.entries.contains_key(*dep_pair)
                    && reqs.contains(&target_pair)
            })
            .map(|(dep_pair, _)| dep_pair.clone())
            .collect()
    }

    pub(crate) fn casts_using_function(&self, func_id: &ObjectId) -> Vec<(String, String)> {
        self.entries
            .values()
            .filter_map(|entry| match &entry.method {
                CastEntryMethod::WithFunction(Some(id)) if id == func_id => {
                    Some((entry.source.clone(), entry.target.clone()))
                }
                _ => None,
            })
            .collect()
    }

    pub(crate) fn remove_casts_using_function(&mut self, func_id: &ObjectId) -> bool {
        let matches = self.casts_using_function(func_id);
        let mut changed = false;
        for (source, target) in matches {
            if self.remove_cast(&source, &target) {
                changed = true;
            }
        }
        changed
    }

    /// Returns `true` if any custom cast involving `type_name` survives outside the `dropping_types` / `dropping_funcs` closure.
    pub(crate) fn has_external_casts_for_type(
        &self,
        type_name: &str,
        co_dropped: &std::collections::HashSet<ObjectId>,
        internal_group: &[String],
    ) -> bool {
        let array_name = format!("{type_name}[]");
        let is_co_dropped_cast = |src: &str, dst: &str, method: Option<&CastEntryMethod>| -> bool {
            if co_dropped.contains(&ObjectId::new("", format!("{src}->{dst}"))) {
                return true;
            }
            if let Some(CastEntryMethod::WithFunction(Some(fn_id))) = method
                && co_dropped.contains(fn_id)
            {
                return true;
            }
            if internal_group.len() > 1
                && src != dst
                && internal_group.iter().any(|g| g == src)
                && internal_group.iter().any(|g| g == dst)
            {
                let src_bare = src.rsplit_once('.').map_or(src, |(_, b)| b);
                let dst_bare = dst.rsplit_once('.').map_or(dst, |(_, b)| b);
                return matches!(
                    method,
                    Some(CastEntryMethod::WithFunction(Some(fn_id)))
                        if fn_id.name.starts_with(&format!("{dst_bare}("))
                            || fn_id.name.ends_with(&format!("({src_bare})"))
                            || fn_id.name.ends_with(&format!("({src})"))
                );
            }
            false
        };
        if self.full_coverage {
            return self.entries.values().any(|entry| {
                let touches = entry.source == type_name
                    || entry.target == type_name
                    || entry.source == array_name
                    || entry.target == array_name;
                touches && !is_co_dropped_cast(&entry.source, &entry.target, Some(&entry.method))
            });
        }
        self.has_casts_for_type(type_name)
    }

    pub(crate) fn has_casts_for_type(&self, type_name: &str) -> bool {
        let array_name = format!("{type_name}[]");
        self.entries.keys().any(|(source, target)| {
            source == type_name
                || target == type_name
                || source == &array_name
                || target == &array_name
        }) || self.implicit.iter().any(|(src, targets)| {
            src == type_name
                || src == &array_name
                || targets.contains(type_name)
                || targets.contains(&array_name)
        })
    }

    pub(crate) fn remove_casts_for_type(&mut self, type_name: &str) -> bool {
        let array_name = format!("{type_name}[]");
        let pairs: Vec<(String, String)> = self
            .entries
            .keys()
            .filter(|(source, target)| {
                source == type_name
                    || target == type_name
                    || source == &array_name
                    || target == &array_name
            })
            .cloned()
            .collect();
        let mut changed = false;
        for (source, target) in pairs {
            if self.remove_cast(&source, &target) {
                changed = true;
            }
        }
        for key in [type_name, array_name.as_str()] {
            if self.implicit.remove(key).is_some() {
                changed = true;
            }
        }
        let empty_sources: Vec<String> = self
            .implicit
            .iter_mut()
            .filter_map(|(src, targets)| {
                if targets.remove(type_name) {
                    changed = true;
                }
                if targets.remove(&array_name) {
                    changed = true;
                }
                targets.is_empty().then(|| src.clone())
            })
            .collect();
        for src in empty_sources {
            self.implicit.remove(&src);
        }
        changed
    }

    pub(crate) fn rewire_function_id(&mut self, old_id: &ObjectId, new_id: &ObjectId) -> bool {
        let mut changed = false;
        for entry in self.entries.values_mut() {
            if let CastEntryMethod::WithFunction(Some(id)) = &mut entry.method
                && id == old_id
            {
                *id = new_id.clone();
                changed = true;
            }
        }
        changed
    }

    /// Updates all cast source and target type keys when a user-defined type is renamed from `old_name` to `new_name`.
    pub(crate) fn rewire_type_name(&mut self, old_name: &str, new_name: &str) -> bool {
        if old_name == new_name {
            return false;
        }
        let old_array = format!("{old_name}[]");
        let new_array = format!("{new_name}[]");
        let remap = |name: &str| -> Option<String> {
            if name == old_name {
                Some(new_name.to_string())
            } else if name == old_array {
                Some(new_array.clone())
            } else {
                None
            }
        };
        let mut updated = Vec::new();
        let mut to_remove = Vec::new();
        for entry in self.entries.values() {
            let src_new = remap(&entry.source);
            let dst_new = remap(&entry.target);
            if src_new.is_some() || dst_new.is_some() {
                let mut cloned = entry.clone();
                to_remove.push((cloned.source.clone(), cloned.target.clone()));
                if let Some(s) = src_new {
                    cloned.source = s;
                }
                if let Some(t) = dst_new {
                    cloned.target = t;
                }
                updated.push(cloned);
            }
        }
        let mut remapped_deps = BTreeMap::new();
        for ((dep_src, dep_dst), reqs) in std::mem::take(&mut self.cast_dependencies) {
            let new_key = (
                remap(&dep_src).unwrap_or(dep_src),
                remap(&dep_dst).unwrap_or(dep_dst),
            );
            let new_reqs = reqs
                .into_iter()
                .map(|(r_src, r_dst)| {
                    (
                        remap(&r_src).unwrap_or(r_src),
                        remap(&r_dst).unwrap_or(r_dst),
                    )
                })
                .collect();
            remapped_deps.insert(new_key, new_reqs);
        }
        let mut changed = !updated.is_empty();
        for (s, t) in to_remove {
            self.remove_cast(&s, &t);
        }
        for entry in updated {
            self.insert_cast(entry);
        }
        self.cast_dependencies = remapped_deps;
        if !self.full_coverage {
            let mut new_implicit = BTreeMap::new();
            for (src, targets) in std::mem::take(&mut self.implicit) {
                let mapped_src = remap(&src);
                if mapped_src.is_some() {
                    changed = true;
                }
                let final_src = mapped_src.unwrap_or(src);
                let entry_targets = new_implicit.entry(final_src).or_insert_with(BTreeSet::new);
                for dst in targets {
                    let mapped_dst = remap(&dst);
                    if mapped_dst.is_some() {
                        changed = true;
                    }
                    entry_targets.insert(mapped_dst.unwrap_or(dst));
                }
            }
            self.implicit = new_implicit;
        }
        changed
    }

    /// Updates all cast source, target, and function schema prefixes when a schema is renamed from `old_schema` to `new_schema`.
    pub(crate) fn rewire_schema(&mut self, old_schema: &str, new_schema: &str) -> bool {
        if old_schema == new_schema {
            return false;
        }
        let prefix = format!("{old_schema}.");
        let remap_type = |name: &str| -> Option<String> {
            name.strip_prefix(&prefix)
                .map(|rest| format!("{new_schema}.{rest}"))
        };
        let mut updated = Vec::new();
        let mut to_remove = Vec::new();
        for entry in self.entries.values() {
            let src_new = remap_type(&entry.source);
            let dst_new = remap_type(&entry.target);
            let fn_new = match &entry.method {
                CastEntryMethod::WithFunction(Some(id)) if id.schema == old_schema => {
                    Some(ObjectId::new(new_schema, id.name.clone()))
                }
                _ => None,
            };
            if src_new.is_some() || dst_new.is_some() || fn_new.is_some() {
                let mut cloned = entry.clone();
                to_remove.push((cloned.source.clone(), cloned.target.clone()));
                if let Some(s) = src_new {
                    cloned.source = s;
                }
                if let Some(t) = dst_new {
                    cloned.target = t;
                }
                if let Some(f) = fn_new {
                    cloned.method = CastEntryMethod::WithFunction(Some(f));
                }
                updated.push(cloned);
            }
        }
        let mut remapped_deps = BTreeMap::new();
        for ((dep_src, dep_dst), reqs) in std::mem::take(&mut self.cast_dependencies) {
            let new_key = (
                remap_type(&dep_src).unwrap_or(dep_src),
                remap_type(&dep_dst).unwrap_or(dep_dst),
            );
            let new_reqs = reqs
                .into_iter()
                .map(|(r_src, r_dst)| {
                    (
                        remap_type(&r_src).unwrap_or(r_src),
                        remap_type(&r_dst).unwrap_or(r_dst),
                    )
                })
                .collect();
            remapped_deps.insert(new_key, new_reqs);
        }
        let mut changed = !updated.is_empty();
        for (s, t) in to_remove {
            self.remove_cast(&s, &t);
        }
        for entry in updated {
            self.insert_cast(entry);
        }
        self.cast_dependencies = remapped_deps;
        if !self.full_coverage {
            let mut new_implicit = BTreeMap::new();
            for (src, targets) in std::mem::take(&mut self.implicit) {
                let mapped_src = remap_type(&src);
                if mapped_src.is_some() {
                    changed = true;
                }
                let final_src = mapped_src.unwrap_or(src);
                let entry_targets = new_implicit.entry(final_src).or_insert_with(BTreeSet::new);
                for dst in targets {
                    let mapped_dst = remap_type(&dst);
                    if mapped_dst.is_some() {
                        changed = true;
                    }
                    entry_targets.insert(mapped_dst.unwrap_or(dst));
                }
            }
            self.implicit = new_implicit;
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalogue() -> CastCatalogue {
        CastCatalogue::new(
            [("integer", "bigint"), ("character varying", "text")]
                .into_iter()
                .map(|(source, target)| (source.to_string(), target.to_string())),
        )
    }

    #[test]
    fn a_recorded_cast_is_implicit() {
        let catalogue = catalogue();
        assert!(catalogue.coerces_implicitly("integer", "bigint"));
        assert!(catalogue.coerces_implicitly("character varying", "text"));
    }

    #[test]
    fn a_type_coerces_to_itself() {
        assert!(catalogue().coerces_implicitly("integer", "integer"));
    }

    #[test]
    fn an_unrecorded_cast_is_not_implicit() {
        let catalogue = catalogue();
        assert!(!catalogue.coerces_implicitly("bigint", "integer"));
        assert!(!catalogue.coerces_implicitly("integer", "text"));
    }
}
