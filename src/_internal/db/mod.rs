//! Synchronized baseline database cache format, validation, and encrypted on-disk storage.

pub(crate) mod cache;
#[cfg(feature = "cache-io")]
pub(crate) mod cache_file;
