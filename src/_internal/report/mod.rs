//! Violation reporting, terminal/JSON/SARIF formatters, and interactive TUI inspector.

#[cfg(feature = "cli")]
pub(crate) mod interactive;
pub(crate) mod reporter;
#[cfg(test)]
mod reporter_tests;
pub(crate) mod violations;
