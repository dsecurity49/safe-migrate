//! Migration analysis engine orchestrating SQL parsing, resolution, state simulation, and rule evaluation.

#![allow(clippy::module_inception)]

pub(crate) mod do_block;
pub(crate) mod engine;
pub(crate) mod pre_state_footprint;

#[cfg(test)]
mod pre_state_footprint_tests;
