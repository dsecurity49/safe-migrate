//! PostgreSQL identifier types and syntax-tree visitor converting `squawk_syntax` AST nodes into [`crate::_internal::analysis::facts::StatementFact`]s.

pub(crate) mod identifiers;
pub(crate) mod visitor;

#[cfg(test)]
mod visitor_tests;
