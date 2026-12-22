//! State transitions for text search parsers, templates, dictionaries, and configurations.

use crate::_internal::analysis::facts::{
    AlterTextSearchActionFact, AlterTextSearchFact, CreateTextSearchFact, DropTextSearchFact,
    TextSearchObjectKind,
};
use crate::_internal::analysis::state::{
    AnalysisState, EvidenceCode, HashMap, MutationResult, SearchPathEntry,
};
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::db::cache::{TsConfigCache, TsDictCache, TsParserCache, TsTemplateCache};
impl AnalysisState {
    fn lookup_ts_id<T>(
        &self,
        qn: &crate::_internal::ast::identifiers::QualifiedName,
        map: &HashMap<ObjectId, T>,
    ) -> Option<ObjectId> {
        if let Some(ref s) = qn.schema {
            let id = ObjectId::new(s.resolve(), qn.name.resolve());
            return map.contains_key(&id).then_some(id);
        }
        let name = qn.name.resolve();
        for entry in &self.local.search_path {
            if let SearchPathEntry::Schema(schema) = entry {
                let id = ObjectId::new(schema, &name);
                if map.contains_key(&id) {
                    return Some(id);
                }
            }
        }
        let pg_id = ObjectId::new("pg_catalog", &name);
        map.contains_key(&pg_id).then_some(pg_id)
    }

    pub(in crate::_internal::analysis::state) fn apply_create_text_search(
        &mut self,
        fact: &CreateTextSearchFact,
    ) -> MutationResult {
        let id = self.resolve_extensibility_object_id(&fact.name);
        if let Err(conflict) = self.ensure_schema_target(&id.schema) {
            return conflict;
        }
        match fact.kind {
            TextSearchObjectKind::Parser => {
                if self.local.ts_parsers.contains_key(&id) {
                    return MutationResult::conflict(format!(
                        "text search parser \"{}\" already exists",
                        id.name
                    ));
                }
                self.snapshot_ts_parsers();
                self.local.ts_parsers.insert(
                    id.clone(),
                    TsParserCache {
                        schema: id.schema,
                        name: id.name,
                    },
                );
            }
            TextSearchObjectKind::Template => {
                if self.local.ts_templates.contains_key(&id) {
                    return MutationResult::conflict(format!(
                        "text search template \"{}\" already exists",
                        id.name
                    ));
                }
                self.snapshot_ts_templates();
                self.local.ts_templates.insert(
                    id.clone(),
                    TsTemplateCache {
                        schema: id.schema,
                        name: id.name,
                    },
                );
            }
            TextSearchObjectKind::Dictionary => {
                if self.local.ts_dicts.contains_key(&id) {
                    return MutationResult::conflict(format!(
                        "text search dictionary \"{}\" already exists",
                        id.name
                    ));
                }
                let template = match &fact.template {
                    Some(tqn) => match self.lookup_ts_id(tqn, &self.local.ts_templates) {
                        Some(tid) => tid,
                        None if self.ts_catalog_authoritative() => {
                            return MutationResult::conflict(format!(
                                "text search template \"{}\" does not exist",
                                tqn.name.resolve()
                            ));
                        }
                        None => self.resolve_extensibility_object_id(tqn),
                    },
                    None => ObjectId::new("pg_catalog", "simple"),
                };
                self.snapshot_ts_dicts();
                self.local.ts_dicts.insert(
                    id.clone(),
                    TsDictCache {
                        schema: id.schema,
                        name: id.name,
                        template,
                        owner: Some(self.local.current_role.clone()),
                    },
                );
            }
            TextSearchObjectKind::Configuration => {
                if self.local.ts_configs.contains_key(&id) {
                    return MutationResult::conflict(format!(
                        "text search configuration \"{}\" already exists",
                        id.name
                    ));
                }
                let (parser, dictionaries) = if let Some(ref copy_qn) = fact.copy_from {
                    match self.lookup_ts_id(copy_qn, &self.local.ts_configs) {
                        Some(src_id) => {
                            let src = &self.local.ts_configs[&src_id];
                            (src.parser.clone(), src.dictionaries.clone())
                        }
                        None if self.ts_catalog_authoritative() => {
                            return MutationResult::conflict(format!(
                                "text search configuration \"{}\" does not exist",
                                copy_qn.name.resolve()
                            ));
                        }
                        None => (ObjectId::new("pg_catalog", "default"), Vec::new()),
                    }
                } else if let Some(ref parser_qn) = fact.parser {
                    let pid = match self.lookup_ts_id(parser_qn, &self.local.ts_parsers) {
                        Some(pid) => pid,
                        None if self.ts_catalog_authoritative() => {
                            return MutationResult::conflict(format!(
                                "text search parser \"{}\" does not exist",
                                parser_qn.name.resolve()
                            ));
                        }
                        None => self.resolve_extensibility_object_id(parser_qn),
                    };
                    (pid, Vec::new())
                } else {
                    (ObjectId::new("pg_catalog", "default"), Vec::new())
                };
                self.snapshot_ts_configs();
                self.local.ts_configs.insert(
                    id.clone(),
                    TsConfigCache {
                        schema: id.schema,
                        name: id.name,
                        parser,
                        owner: Some(self.local.current_role.clone()),
                        dictionaries,
                    },
                );
            }
        }
        MutationResult::Applied
    }

    pub(in crate::_internal::analysis::state) fn apply_alter_text_search(
        &mut self,
        fact: &AlterTextSearchFact,
    ) -> MutationResult {
        match fact.kind {
            TextSearchObjectKind::Parser => {
                let Some(id) = self.lookup_ts_id(&fact.name, &self.local.ts_parsers) else {
                    if self.ts_catalog_authoritative() {
                        return MutationResult::conflict(format!(
                            "text search parser \"{}\" does not exist",
                            fact.name.name.resolve()
                        ));
                    }
                    return self.unresolved(EvidenceCode::UnknownObjectState);
                };
                let new_id = match &fact.action {
                    AlterTextSearchActionFact::RenameTo(new_name) => {
                        ObjectId::new(id.schema.clone(), new_name.clone())
                    }
                    AlterTextSearchActionFact::SetSchema(new_schema) => {
                        if let Err(c) = self.ensure_schema_target(new_schema) {
                            return c;
                        }
                        ObjectId::new(new_schema.clone(), id.name.clone())
                    }
                    _ => return MutationResult::Applied,
                };
                if self.local.ts_parsers.contains_key(&new_id) {
                    return MutationResult::conflict(format!(
                        "text search parser \"{}\" already exists",
                        new_id.name
                    ));
                }
                self.snapshot_ts_parsers();
                self.local.ts_parsers.remove(&id);
                self.local.ts_parsers.insert(
                    new_id.clone(),
                    TsParserCache {
                        schema: new_id.schema.clone(),
                        name: new_id.name.clone(),
                    },
                );
                // Propagate to configs using this parser.
                if self.local.ts_configs.values().any(|c| c.parser == id) {
                    self.snapshot_ts_configs();
                    for cfg in self.local.ts_configs.values_mut() {
                        if cfg.parser == id {
                            cfg.parser = new_id.clone();
                        }
                    }
                }
            }
            TextSearchObjectKind::Template => {
                let Some(id) = self.lookup_ts_id(&fact.name, &self.local.ts_templates) else {
                    if self.ts_catalog_authoritative() {
                        return MutationResult::conflict(format!(
                            "text search template \"{}\" does not exist",
                            fact.name.name.resolve()
                        ));
                    }
                    return self.unresolved(EvidenceCode::UnknownObjectState);
                };
                let new_id = match &fact.action {
                    AlterTextSearchActionFact::RenameTo(new_name) => {
                        ObjectId::new(id.schema.clone(), new_name.clone())
                    }
                    AlterTextSearchActionFact::SetSchema(new_schema) => {
                        if let Err(c) = self.ensure_schema_target(new_schema) {
                            return c;
                        }
                        ObjectId::new(new_schema.clone(), id.name.clone())
                    }
                    _ => return MutationResult::Applied,
                };
                if self.local.ts_templates.contains_key(&new_id) {
                    return MutationResult::conflict(format!(
                        "text search template \"{}\" already exists",
                        new_id.name
                    ));
                }
                self.snapshot_ts_templates();
                self.local.ts_templates.remove(&id);
                self.local.ts_templates.insert(
                    new_id.clone(),
                    TsTemplateCache {
                        schema: new_id.schema.clone(),
                        name: new_id.name.clone(),
                    },
                );
                if self.local.ts_dicts.values().any(|d| d.template == id) {
                    self.snapshot_ts_dicts();
                    for dict in self.local.ts_dicts.values_mut() {
                        if dict.template == id {
                            dict.template = new_id.clone();
                        }
                    }
                }
            }
            TextSearchObjectKind::Dictionary => {
                let Some(id) = self.lookup_ts_id(&fact.name, &self.local.ts_dicts) else {
                    if self.ts_catalog_authoritative() {
                        return MutationResult::conflict(format!(
                            "text search dictionary \"{}\" does not exist",
                            fact.name.name.resolve()
                        ));
                    }
                    return self.unresolved(EvidenceCode::UnknownObjectState);
                };
                match &fact.action {
                    AlterTextSearchActionFact::Options => {}
                    AlterTextSearchActionFact::OwnerTo(role) => {
                        if let Err(res) = self.validate_role_facts(std::slice::from_ref(role)) {
                            return res;
                        }
                        let owner = self
                            .role_fact_identity(role)
                            .map(|(n, _)| n)
                            .unwrap_or_else(|| self.local.current_role.clone());
                        self.snapshot_ts_dicts();
                        if let Some(d) = self.local.ts_dicts.get_mut(&id) {
                            d.owner = Some(owner);
                        }
                    }
                    AlterTextSearchActionFact::RenameTo(new_name) => {
                        let new_id = ObjectId::new(id.schema.clone(), new_name.clone());
                        if self.local.ts_dicts.contains_key(&new_id) {
                            return MutationResult::conflict(format!(
                                "text search dictionary \"{new_name}\" already exists"
                            ));
                        }
                        self.snapshot_ts_dicts();
                        if let Some(mut d) = self.local.ts_dicts.remove(&id) {
                            d.name = new_name.clone();
                            self.local.ts_dicts.insert(new_id.clone(), d);
                        }
                        if self
                            .local
                            .ts_configs
                            .values()
                            .any(|c| c.dictionaries.contains(&id))
                        {
                            self.snapshot_ts_configs();
                            for cfg in self.local.ts_configs.values_mut() {
                                for d in &mut cfg.dictionaries {
                                    if *d == id {
                                        *d = new_id.clone();
                                    }
                                }
                            }
                        }
                    }
                    AlterTextSearchActionFact::SetSchema(new_schema) => {
                        if let Err(c) = self.ensure_schema_target(new_schema) {
                            return c;
                        }
                        let new_id = ObjectId::new(new_schema.clone(), id.name.clone());
                        if self.local.ts_dicts.contains_key(&new_id) {
                            return MutationResult::conflict(format!(
                                "text search dictionary \"{}\" already exists in schema \"{new_schema}\"",
                                id.name
                            ));
                        }
                        self.snapshot_ts_dicts();
                        if let Some(mut d) = self.local.ts_dicts.remove(&id) {
                            d.schema = new_schema.clone();
                            self.local.ts_dicts.insert(new_id.clone(), d);
                        }
                        if self
                            .local
                            .ts_configs
                            .values()
                            .any(|c| c.dictionaries.contains(&id))
                        {
                            self.snapshot_ts_configs();
                            for cfg in self.local.ts_configs.values_mut() {
                                for d in &mut cfg.dictionaries {
                                    if *d == id {
                                        *d = new_id.clone();
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            TextSearchObjectKind::Configuration => {
                let Some(id) = self.lookup_ts_id(&fact.name, &self.local.ts_configs) else {
                    if self.ts_catalog_authoritative() {
                        return MutationResult::conflict(format!(
                            "text search configuration \"{}\" does not exist",
                            fact.name.name.resolve()
                        ));
                    }
                    return self.unresolved(EvidenceCode::UnknownObjectState);
                };
                match &fact.action {
                    AlterTextSearchActionFact::AddMapping { dictionaries }
                    | AlterTextSearchActionFact::AlterMapping { dictionaries } => {
                        let mut resolved_dicts = Vec::new();
                        for dqn in dictionaries {
                            match self.lookup_ts_id(dqn, &self.local.ts_dicts) {
                                Some(did) => resolved_dicts.push(did),
                                None if self.ts_catalog_authoritative() => {
                                    return MutationResult::conflict(format!(
                                        "text search dictionary \"{}\" does not exist",
                                        dqn.name.resolve()
                                    ));
                                }
                                None => {
                                    resolved_dicts.push(self.resolve_extensibility_object_id(dqn))
                                }
                            }
                        }
                        self.snapshot_ts_configs();
                        if let Some(cfg) = self.local.ts_configs.get_mut(&id) {
                            for did in resolved_dicts {
                                if !cfg.dictionaries.contains(&did) {
                                    cfg.dictionaries.push(did);
                                }
                            }
                        }
                    }
                    AlterTextSearchActionFact::DropMapping | AlterTextSearchActionFact::Options => {
                    }
                    AlterTextSearchActionFact::OwnerTo(role) => {
                        if let Err(res) = self.validate_role_facts(std::slice::from_ref(role)) {
                            return res;
                        }
                        let owner = self
                            .role_fact_identity(role)
                            .map(|(n, _)| n)
                            .unwrap_or_else(|| self.local.current_role.clone());
                        self.snapshot_ts_configs();
                        if let Some(cfg) = self.local.ts_configs.get_mut(&id) {
                            cfg.owner = Some(owner);
                        }
                    }
                    AlterTextSearchActionFact::RenameTo(new_name) => {
                        let new_id = ObjectId::new(id.schema.clone(), new_name.clone());
                        if self.local.ts_configs.contains_key(&new_id) {
                            return MutationResult::conflict(format!(
                                "text search configuration \"{new_name}\" already exists"
                            ));
                        }
                        self.snapshot_ts_configs();
                        if let Some(mut cfg) = self.local.ts_configs.remove(&id) {
                            cfg.name = new_name.clone();
                            self.local.ts_configs.insert(new_id, cfg);
                        }
                    }
                    AlterTextSearchActionFact::SetSchema(new_schema) => {
                        if let Err(c) = self.ensure_schema_target(new_schema) {
                            return c;
                        }
                        let new_id = ObjectId::new(new_schema.clone(), id.name.clone());
                        if self.local.ts_configs.contains_key(&new_id) {
                            return MutationResult::conflict(format!(
                                "text search configuration \"{}\" already exists in schema \"{new_schema}\"",
                                id.name
                            ));
                        }
                        self.snapshot_ts_configs();
                        if let Some(mut cfg) = self.local.ts_configs.remove(&id) {
                            cfg.schema = new_schema.clone();
                            self.local.ts_configs.insert(new_id, cfg);
                        }
                    }
                }
            }
        }
        MutationResult::Applied
    }

    pub(in crate::_internal::analysis::state) fn apply_drop_text_search(
        &mut self,
        fact: &DropTextSearchFact,
    ) -> MutationResult {
        match fact.kind {
            TextSearchObjectKind::Parser => {
                let Some(id) = self.lookup_ts_id(&fact.name, &self.local.ts_parsers) else {
                    if fact.if_exists {
                        return MutationResult::NoOp;
                    }
                    if self.ts_catalog_authoritative() {
                        return MutationResult::conflict(format!(
                            "text search parser \"{}\" does not exist",
                            fact.name.name.resolve()
                        ));
                    }
                    return self.unresolved(EvidenceCode::UnknownObjectState);
                };
                let deps: Vec<ObjectId> = self
                    .local
                    .ts_configs
                    .iter()
                    .filter_map(|(cid, cfg)| (cfg.parser == id).then_some(cid.clone()))
                    .collect();
                if !deps.is_empty() && !fact.cascade {
                    return MutationResult::conflict(format!(
                        "cannot drop text search parser \"{}\" because text search configuration \"{}\" depends on it; use CASCADE",
                        id.name, deps[0].name
                    ));
                }
                if !deps.is_empty() {
                    self.snapshot_ts_configs();
                    for cid in deps {
                        self.local.ts_configs.remove(&cid);
                    }
                }
                self.snapshot_ts_parsers();
                self.local.ts_parsers.remove(&id);
            }
            TextSearchObjectKind::Template => {
                let Some(id) = self.lookup_ts_id(&fact.name, &self.local.ts_templates) else {
                    if fact.if_exists {
                        return MutationResult::NoOp;
                    }
                    if self.ts_catalog_authoritative() {
                        return MutationResult::conflict(format!(
                            "text search template \"{}\" does not exist",
                            fact.name.name.resolve()
                        ));
                    }
                    return self.unresolved(EvidenceCode::UnknownObjectState);
                };
                let deps: Vec<ObjectId> = self
                    .local
                    .ts_dicts
                    .iter()
                    .filter_map(|(did, d)| (d.template == id).then_some(did.clone()))
                    .collect();
                if !deps.is_empty() && !fact.cascade {
                    return MutationResult::conflict(format!(
                        "cannot drop text search template \"{}\" because text search dictionary \"{}\" depends on it; use CASCADE",
                        id.name, deps[0].name
                    ));
                }
                if !deps.is_empty() {
                    self.snapshot_ts_dicts();
                    self.snapshot_ts_configs();
                    for did in deps {
                        self.local.ts_dicts.remove(&did);
                        for cfg in self.local.ts_configs.values_mut() {
                            cfg.dictionaries.retain(|d| d != &did);
                        }
                    }
                }
                self.snapshot_ts_templates();
                self.local.ts_templates.remove(&id);
            }
            TextSearchObjectKind::Dictionary => {
                let Some(id) = self.lookup_ts_id(&fact.name, &self.local.ts_dicts) else {
                    if fact.if_exists {
                        return MutationResult::NoOp;
                    }
                    if self.ts_catalog_authoritative() {
                        return MutationResult::conflict(format!(
                            "text search dictionary \"{}\" does not exist",
                            fact.name.name.resolve()
                        ));
                    }
                    return self.unresolved(EvidenceCode::UnknownObjectState);
                };
                let deps: Vec<ObjectId> = self
                    .local
                    .ts_configs
                    .iter()
                    .filter_map(|(cid, cfg)| cfg.dictionaries.contains(&id).then_some(cid.clone()))
                    .collect();
                if !deps.is_empty() && !fact.cascade {
                    return MutationResult::conflict(format!(
                        "cannot drop text search dictionary \"{}\" because text search configuration \"{}\" depends on it; use CASCADE",
                        id.name, deps[0].name
                    ));
                }
                if !deps.is_empty() {
                    self.snapshot_ts_configs();
                    for cfg in self.local.ts_configs.values_mut() {
                        cfg.dictionaries.retain(|d| d != &id);
                    }
                }
                self.snapshot_ts_dicts();
                self.local.ts_dicts.remove(&id);
            }
            TextSearchObjectKind::Configuration => {
                let Some(id) = self.lookup_ts_id(&fact.name, &self.local.ts_configs) else {
                    if fact.if_exists {
                        return MutationResult::NoOp;
                    }
                    if self.ts_catalog_authoritative() {
                        return MutationResult::conflict(format!(
                            "text search configuration \"{}\" does not exist",
                            fact.name.name.resolve()
                        ));
                    }
                    return self.unresolved(EvidenceCode::UnknownObjectState);
                };
                self.snapshot_ts_configs();
                self.local.ts_configs.remove(&id);
            }
        }
        MutationResult::Applied
    }

    // ── Schema Rename & Drop Cascade Hooks ────────────────────────────────
}
