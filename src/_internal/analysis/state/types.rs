//! Type and domain resolution helpers on [`AnalysisState`].
//!
//! Resolves SQL type spellings across built-in aliases, `search_path`, array element types,
//! range/multirange pairs, and composite field types.

use super::*;
use crate::_internal::model::relation::RelationState;

impl AnalysisState {
    /// Resolve a type spelling against local overlays, row types, and the
    /// search path, preserving array element identity.
    pub(super) fn resolve_type_reference_from_catalog(
        raw: &str,
        types: &HashMap<ObjectId, TypeOverlay>,
        search_path: &[SearchPathEntry],
        row_type_exists: impl Fn(&ObjectId) -> bool,
    ) -> Option<ObjectId> {
        let parsed = Self::parse_type_reference(raw).or_else(|| {
            let mut tok = raw.trim();
            let mut arr = false;
            while let Some(w) = tok.strip_suffix("[]") {
                arr = true;
                tok = w.trim_end();
            }
            let (s, n) = tok.split_once('.')?;
            (!s.is_empty() && !n.is_empty()).then(|| (Some(s.to_string()), n.to_string(), arr))
        });
        let (schema, name, is_array) = parsed?;
        // PostgreSQL names an array type after its element and renders it with
        // one `[]`, which is the spelling `format_type` gives the catalog.
        let array_name = is_array.then(|| format!("{name}[]"));
        let as_array = move |element: ObjectId| match &array_name {
            Some(array_name) => ObjectId::new(&element.schema, array_name.clone()),
            None => element,
        };
        if let Some(schema) = schema {
            let candidate = ObjectId::new(schema, name);
            return (matches!(types.get(&candidate), Some(TypeOverlay::Present(_)))
                || row_type_exists(&candidate))
            .then(|| as_array(candidate));
        }
        search_path.iter().find_map(|entry| {
            let schema = entry.searched_schema()?;
            let candidate = ObjectId::new(schema, &name);
            (matches!(types.get(&candidate), Some(TypeOverlay::Present(_)))
                || row_type_exists(&candidate))
            .then(|| as_array(candidate))
        })
    }

    /// Parse a SQL type name exactly enough to resolve modeled named types.
    /// Quoted identifiers retain their case, unquoted identifiers fold to
    /// lowercase. Array suffixes name the element's own array type, and any
    /// number of them collapse onto that one type.
    pub(super) fn parse_type_reference(raw: &str) -> Option<(Option<String>, String, bool)> {
        let mut token = raw.trim();
        let mut is_array = false;
        while let Some(without_array) = token.strip_suffix("[]") {
            is_array = true;
            token = without_array.trim_end();
        }

        let mut parts = Vec::new();
        let mut current = String::new();
        let mut quoted = false;
        let mut part_is_quoted = false;
        let mut chars = token.chars().peekable();
        while let Some(character) = chars.next() {
            match character {
                '"' if quoted && chars.peek() == Some(&'"') => {
                    current.push('"');
                    chars.next();
                }
                '"' => {
                    quoted = !quoted;
                    part_is_quoted = true;
                }
                '.' if !quoted => {
                    parts.push(Self::resolve_type_identifier(&current, part_is_quoted)?);
                    current.clear();
                    part_is_quoted = false;
                }
                character if !quoted && character.is_whitespace() => {}
                character => current.push(character),
            }
        }
        if quoted {
            return None;
        }
        parts.push(Self::resolve_type_identifier(&current, part_is_quoted)?);
        match parts.as_slice() {
            [name] => Some((None, name.clone(), is_array)),
            [schema, name] => Some((Some(schema.clone()), name.clone(), is_array)),
            _ => None,
        }
    }

    pub(super) fn resolve_type_identifier(identifier: &str, quoted: bool) -> Option<String> {
        (!identifier.is_empty()).then(|| {
            if quoted {
                identifier.to_string()
            } else {
                identifier.to_lowercase()
            }
        })
    }

    /// Whether the server can resolve a declared type: a built-in, a type the
    /// migration created, or one the baseline holds.
    pub(crate) fn declared_type_resolves(&self, declared: &str) -> bool {
        ParsedDataType::parse(declared, self.builtin_types()).is_builtin()
            || self.resolve_type_reference(declared).is_some()
    }

    pub(crate) fn strip_array_type_id(id: &ObjectId) -> (ObjectId, bool) {
        let mut name = id.name.as_str();
        let mut is_array = false;
        while let Some(stripped) = name.strip_suffix("[]") {
            name = stripped;
            is_array = true;
        }
        (ObjectId::new(&id.schema, name), is_array)
    }

    /// Collect a domain and every domain derived from it through local
    /// base-type links; baseline-only derivations are not followed.
    pub(crate) fn domain_closure(&self, domain: &ObjectId) -> HashSet<ObjectId> {
        let mut derived_by_base: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
        for (id, overlay) in &self.local.types {
            let TypeOverlay::Present(TypeState {
                kind:
                    TypeKind::Domain {
                        base_type_id: Some(base),
                        ..
                    },
                ..
            }) = overlay
            else {
                continue;
            };
            derived_by_base
                .entry(base.clone())
                .or_default()
                .push(id.clone());
        }

        let mut domains = HashSet::from([domain.clone()]);
        let mut pending = vec![domain.clone()];
        while let Some(base) = pending.pop() {
            let Some(derived) = derived_by_base.get(&base) else {
                continue;
            };
            for id in derived {
                if domains.insert(id.clone()) {
                    pending.push(id.clone());
                }
            }
        }
        domains
    }

    /// Relations whose columns use the domain or a domain derived from it.
    /// Container columns are reported separately because PostgreSQL refuses to
    /// validate a domain that is stored inside an array, composite, or range.
    pub(crate) fn relations_using_domain(&self, domain: &ObjectId) -> Vec<&RelationState> {
        let domains = self.domain_closure(domain);
        self.local
            .relations
            .values()
            .filter_map(|overlay| {
                let RelationOverlay::Present(relation) = overlay else {
                    return None;
                };
                relation
                    .columns
                    .iter()
                    .any(|column| {
                        column.type_id.as_ref().is_some_and(|id| {
                            let (element, is_array) = Self::strip_array_type_id(id);
                            !is_array && domains.contains(&element)
                        })
                    })
                    .then_some(relation)
            })
            .collect()
    }

    pub(crate) fn domain_container_validation_conflict(&self, domain: &ObjectId) -> Option<String> {
        let domains = self.domain_closure(domain);
        for overlay in self.local.relations.values() {
            let RelationOverlay::Present(relation) = overlay else {
                continue;
            };
            for column in &relation.columns {
                let Some(type_id) = &column.type_id else {
                    continue;
                };
                if self.type_stores_domain_in_container(type_id, &domains, &mut HashSet::new()) {
                    return Some(format!(
                        "cannot alter type '{}' because column '{}.{}' uses it",
                        domain, relation.id, column.name
                    ));
                }
            }
        }
        None
    }

    fn type_stores_domain_in_container(
        &self,
        id: &ObjectId,
        domains: &HashSet<ObjectId>,
        visiting: &mut HashSet<ObjectId>,
    ) -> bool {
        if !visiting.insert(id.clone()) {
            return false;
        }
        let (element, is_array) = Self::strip_array_type_id(id);
        if is_array {
            return self.type_contains_domain(&element, domains, visiting);
        }
        let Some(TypeOverlay::Present(TypeState { kind, .. })) = self.local.types.get(id) else {
            return false;
        };
        match kind {
            TypeKind::Domain { .. } => false,
            TypeKind::Composite { fields } => fields.iter().any(|field| {
                field
                    .data_type_id
                    .as_ref()
                    .is_some_and(|id| self.type_contains_domain(id, domains, visiting))
            }),
            TypeKind::Range { subtype_id, .. } => subtype_id
                .as_ref()
                .is_some_and(|id| self.type_contains_domain(id, domains, visiting)),
            TypeKind::Multirange { range } => range
                .as_ref()
                .is_some_and(|id| self.type_contains_domain(id, domains, visiting)),
            TypeKind::Enum { .. } | TypeKind::Base { .. } => false,
        }
    }

    fn type_contains_domain(
        &self,
        id: &ObjectId,
        domains: &HashSet<ObjectId>,
        visiting: &mut HashSet<ObjectId>,
    ) -> bool {
        let (element, is_array) = Self::strip_array_type_id(id);
        if is_array {
            return self.type_contains_domain(&element, domains, visiting);
        }
        domains.contains(&element)
            || self.type_stores_domain_in_container(&element, domains, visiting)
    }

    pub(crate) fn resolve_type_reference(&self, raw: &str) -> Option<ObjectId> {
        // PostgreSQL searches the session temporary schema before every explicit
        // path entry for types as well as relations, so this must agree with
        // `resolve_type_lookup_name` or one type has two identities.
        let search_path = self.relation_search_path();
        Self::resolve_type_reference_from_catalog(raw, &self.local.types, &search_path, |id| {
            matches!(
                self.local.relations.get(id),
                Some(RelationOverlay::Present(_))
            )
        })
    }

    /// Unquotes a PostgreSQL single-quoted string literal (`'foo'`, `E'foo'`, `'a''b'`),
    /// returning `None` for non-string literals (numbers, booleans, `NULL`).
    pub(crate) fn unquote_sql_string_literal(raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        let body = trimmed
            .strip_prefix('\'')
            .or_else(|| trimmed.strip_prefix("E'"))
            .or_else(|| trimmed.strip_prefix("e'"))
            .and_then(|rest| rest.strip_suffix('\''))?;
        Some(body.replace("''", "'"))
    }

    /// Resolves an [`ObjectId`] to its underlying enum [`ObjectId`] if it is an enum
    /// (directly or through a chain of domains) with uncommitted values added in the
    /// current transaction.
    pub(crate) fn resolve_tx_added_enum_type_id(&self, start: ObjectId) -> Option<ObjectId> {
        if self.local.tx_added_enum_values.is_empty() {
            return None;
        }
        let mut current = start;
        let mut seen = HashSet::new();
        loop {
            if !seen.insert(current.clone()) {
                return None;
            }
            if self.local.tx_added_enum_values.contains_key(&current) {
                return Some(current);
            }
            let Some(TypeOverlay::Present(TypeState {
                kind:
                    TypeKind::Domain {
                        base_type_id: Some(base_id),
                        ..
                    },
                ..
            })) = self.local.types.get(&current)
            else {
                return None;
            };
            current = base_id.clone();
        }
    }

    /// Resolves a raw type reference to its underlying enum [`ObjectId`] if it has
    /// uncommitted values added in the current transaction.
    pub(crate) fn resolve_tx_added_enum_type(&self, raw: &str) -> Option<ObjectId> {
        if self.local.tx_added_enum_values.is_empty() {
            return None;
        }
        let id = self.resolve_type_reference(raw)?;
        self.resolve_tx_added_enum_type_id(id)
    }

    /// Returns a conflict if `literal` (unescaped enum label text) is an uncommitted value
    /// added to `col_type_id`/`col_type_raw`'s enum type in the current transaction
    /// (PostgreSQL SQLSTATE 55P04).
    pub(crate) fn check_tx_added_enum_literal(
        &self,
        col_type_id: Option<&ObjectId>,
        col_type_raw: Option<&str>,
        literal: &str,
    ) -> Option<MutationResult> {
        if self.local.tx_added_enum_values.is_empty() {
            return None;
        }
        let type_id = col_type_id
            .cloned()
            .and_then(|id| self.resolve_tx_added_enum_type_id(id))
            .or_else(|| col_type_raw.and_then(|raw| self.resolve_tx_added_enum_type(raw)))?;
        let added = self.local.tx_added_enum_values.get(&type_id)?;
        if added.contains(literal) {
            return Some(MutationResult::conflict(format!(
                "unsafe use of new value '{}' of enum type '{}'",
                literal, type_id
            )));
        }
        None
    }

    /// Checks a column `DEFAULT` expression (`ExprIr`, including explicit casts such as
    /// `'refunded'::core.order_status`) against uncommitted enum values added in the
    /// current transaction.
    pub(crate) fn check_tx_added_enum_default_expr(
        &self,
        col_type_id: Option<&ObjectId>,
        col_type_raw: Option<&str>,
        expr: &crate::_internal::analysis::expr_ir::ExprIr,
    ) -> Option<MutationResult> {
        if self.local.tx_added_enum_values.is_empty() {
            return None;
        }
        use crate::_internal::analysis::expr_ir::ExprIr;
        match expr {
            ExprIr::Literal(raw_lit) => {
                let unquoted = Self::unquote_sql_string_literal(raw_lit)?;
                self.check_tx_added_enum_literal(col_type_id, col_type_raw, &unquoted)
            }
            ExprIr::Cast {
                expr: inner,
                target_type,
            } => {
                if let Some(err) =
                    self.check_tx_added_enum_default_expr(None, Some(target_type.as_str()), inner)
                {
                    return Some(err);
                }
                self.check_tx_added_enum_default_expr(col_type_id, col_type_raw, inner)
            }
            _ => None,
        }
    }

    /// The base type of a modeled domain, following chains of domains. An
    /// unresolved or non-domain reference returns `None`.
    pub(crate) fn domain_base_type(&self, raw: &str) -> Option<String> {
        let mut current = self.resolve_type_reference(raw)?;
        let mut seen = HashSet::new();
        loop {
            if !seen.insert(current.clone()) {
                return None;
            }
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
            let Some(base_type_id) = base_type_id else {
                return Some(base_type.clone());
            };
            if matches!(
                self.local.types.get(base_type_id),
                Some(TypeOverlay::Present(TypeState {
                    kind: TypeKind::Domain { .. },
                    ..
                }))
            ) {
                current = base_type_id.clone();
            } else {
                return Some(base_type.clone());
            }
        }
    }

    /// The type of a field on a modeled composite type, following a domain
    /// over that composite type. The field keeps its resolved identity so
    /// routine matching can distinguish same-named types in different schemas.
    pub(crate) fn composite_field_type(
        &self,
        raw: &str,
        field: &str,
    ) -> Option<(String, Option<ObjectId>)> {
        let base = self
            .domain_base_type(raw)
            .unwrap_or_else(|| raw.to_string());
        let id = self.resolve_type_reference(&base)?;
        let Some(TypeOverlay::Present(TypeState {
            kind: TypeKind::Composite { fields },
            ..
        })) = self.local.types.get(&id)
        else {
            return None;
        };
        fields
            .iter()
            .find(|entry| entry.name == field)
            .map(|entry| (entry.data_type.clone(), entry.data_type_id.clone()))
    }

    pub(super) fn type_reference_name(id: &ObjectId, qualified: bool) -> String {
        let quote = |identifier: &str| {
            let unquoted = identifier
                .chars()
                .enumerate()
                .all(|(index, character)| match index {
                    0 => character.is_ascii_lowercase() || character == '_',
                    _ => {
                        character.is_ascii_lowercase()
                            || character.is_ascii_digit()
                            || character == '_'
                            || character == '$'
                    }
                });
            if unquoted {
                identifier.to_string()
            } else {
                squawk_syntax::quote::quote_ident_always(identifier)
            }
        };

        if qualified {
            format!("{}.{}", quote(&id.schema), quote(&id.name))
        } else {
            quote(&id.name)
        }
    }

    /// The identity a declaration `name[]` resolves to. PostgreSQL has one array
    /// type per element, so however many `[]` were written, they name this.
    pub(crate) fn array_type_id(element: &ObjectId) -> ObjectId {
        ObjectId::new(&element.schema, format!("{}[]", element.name))
    }

    /// PostgreSQL replaces the first `range` with `multirange`, otherwise
    /// appends `_multirange`, then clips the result at 63 bytes.
    pub(crate) fn multirange_companion_id(range: &ObjectId) -> ObjectId {
        const MAX_BYTES: usize = 63;
        const SUFFIX: &str = "_multirange";
        let mut name = if let Some(index) = range.name.find("range") {
            format!("{}multi{}", &range.name[..index], &range.name[index..])
        } else {
            let mut end = range.name.len().min(MAX_BYTES - SUFFIX.len());
            while end > 0 && !range.name.is_char_boundary(end) {
                end -= 1;
            }
            format!("{}{}", &range.name[..end], SUFFIX)
        };
        if name.len() > MAX_BYTES {
            let mut end = MAX_BYTES;
            while end > 0 && !name.is_char_boundary(end) {
                end -= 1;
            }
            name.truncate(end);
        }
        ObjectId::new(&range.schema, name)
    }

    /// Whether a resolved type reference names `id` or its array form.
    pub(crate) fn type_reference_matches(reference: Option<&ObjectId>, id: &ObjectId) -> bool {
        reference.is_some_and(|reference| reference == id || reference == &Self::array_type_id(id))
    }

    /// Whether a resolved type reference names any of `ids` or an array form.
    pub(crate) fn type_reference_matches_victims(
        reference: Option<&ObjectId>,
        ids: &HashSet<ObjectId>,
    ) -> bool {
        ids.iter()
            .any(|id| Self::type_reference_matches(reference, id))
    }

    pub(super) fn remapped_type_display(
        raw: &str,
        new_id: &ObjectId,
        schema_changed: bool,
    ) -> String {
        let suffix = raw.find('[').map(|index| &raw[index..]).unwrap_or("");
        // Keep the qualification the reference was written with; a moved type
        // gains one, or the reference would no longer resolve.
        let was_qualified =
            Self::parse_type_reference(raw).is_some_and(|(schema, _, _)| schema.is_some());
        format!(
            "{}{}",
            Self::type_reference_name(new_id, was_qualified || schema_changed),
            suffix
        )
    }

    /// Whether `id` names a partitioned table, which has no storage of its own.
    pub(crate) fn relation_is_partitioned(&self, id: &ObjectId) -> bool {
        match self.local.relations.get(id) {
            Some(RelationOverlay::Present(relation)) => relation.partition_type.is_some(),
            _ => false,
        }
    }

    /// Whether `target` names a relation in `pg_catalog`.
    ///
    /// The server refuses a concurrent reindex only for a catalog relation
    /// (`IsCatalogRelation` is a namespace test); a TOAST table named directly
    /// reindexes concurrently like any other. The analyzer does not carry a
    /// catalog flag, so this recognizes the schema the server uses.
    pub(crate) fn target_is_catalog(
        &self,
        target: &crate::_internal::analysis::mutations::ReindexTargetMutation,
    ) -> bool {
        use crate::_internal::analysis::mutations::ReindexTargetMutation;
        let id = match target {
            ReindexTargetMutation::Table(id) | ReindexTargetMutation::Index(id) => id,
            ReindexTargetMutation::Database(_)
            | ReindexTargetMutation::Schema(_)
            | ReindexTargetMutation::System(_) => return false,
        };
        id.schema == "pg_catalog"
    }

    pub(crate) fn index_is_present(&self, id: &ObjectId) -> bool {
        self.local.graph.edges().iter().any(|edge| {
            matches!(edge.kind, DependencyKind::IndexOnRelation { .. }) && edge.dependent == *id
        })
    }

    pub(crate) fn relation_namespace_object_is_present(&self, id: &ObjectId) -> bool {
        self.relation_is_present(id) || self.sequence_is_present(id) || self.index_is_present(id)
    }

    /// Whether a miss on `id` proves the object is absent from the baseline
    /// rather than merely unknown. Only a synced baseline with relation
    /// coverage can support a `schema-drift` claim.
    pub(crate) fn relation_absence_is_authoritative(&self, id: &ObjectId) -> bool {
        self.schema_absence_is_authoritative(&id.schema)
            && self
                .baseline_coverage
                .has(crate::_internal::db::cache::CatalogFamily::Relations)
    }
}
