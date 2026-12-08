//! In-memory PostgreSQL catalog domain models (relations, columns, constraints, indexes, types,
//! routines, sequences, roles, triggers, publications, extensions, collations, casts, and opclasses).

pub(crate) mod aggregate;
pub(crate) mod aggregate_fallback;
pub(crate) mod builtin_routine;
pub(crate) mod builtin_type;
pub(crate) mod builtin_type_fallback;
pub(crate) mod cast;
pub(crate) mod cast_fallback;
pub(crate) mod collation;
pub(crate) mod column;
pub(crate) mod constraint;
pub(crate) mod data_type;
pub(crate) mod extension;
pub(crate) mod function;
pub(crate) mod index;
pub(crate) mod opclass;
pub(crate) mod relation;
pub(crate) mod reloption;
pub(crate) mod replication;
pub(crate) mod role;
pub(crate) mod schema;
pub(crate) mod sequence;
pub(crate) mod trigger;
pub(crate) mod types;
