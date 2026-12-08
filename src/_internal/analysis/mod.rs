//! Static SQL migration analysis pipeline: AST facts, name/overload resolution, catalog state simulation, and dependency graph.

pub(crate) mod evidence;
pub(crate) mod expr_ir;
pub(crate) mod expr_visitor;
pub(crate) mod facts;
pub(crate) mod graph;
pub(crate) mod mutations;
pub(crate) mod namespace;
pub(crate) mod outcome;
pub(crate) mod resolver;
pub(crate) mod settings;
pub(crate) mod state;
pub(crate) mod transaction;
