//! Embedded uncompressed `SMCACHE15` baseline presets for the browser Hero and
//! Rules Playground.
//!
//! Only the compact Hero row-count stops (`50` through `10M`) and the
//! `live_tests/` rules catalog are embedded so the `.wasm` artifact stays lean.

use safe_migrate::api::Baseline;
use serde::Serialize;
use std::sync::OnceLock;

/// Public descriptor for one selectable Playground baseline preset.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct PresetMeta {
    /// Stable identifier passed in `AnalyzeRequest::preset`.
    pub id: &'static str,
    /// Human-readable label shown in the Playground selector.
    pub label: &'static str,
    /// Estimated row count of `public.orders` for demo stops, if applicable.
    pub orders_rows: Option<u64>,
    /// Whether this preset provides a synchronized catalog baseline.
    pub cache_available: bool,
}

/// All presets exposed to the browser Playground in display order.
pub const PRESETS: &[PresetMeta] = &[
    PresetMeta {
        id: "none",
        label: "No cache (--no-cache)",
        orders_rows: None,
        cache_available: false,
    },
    PresetMeta {
        id: "demo_50",
        label: "Demo · 50 rows",
        orders_rows: Some(50),
        cache_available: true,
    },
    PresetMeta {
        id: "demo_1k",
        label: "Demo · 1k rows",
        orders_rows: Some(1_000),
        cache_available: true,
    },
    PresetMeta {
        id: "demo_50k",
        label: "Demo · 50k rows",
        orders_rows: Some(50_000),
        cache_available: true,
    },
    PresetMeta {
        id: "demo_100k",
        label: "Demo · 100k rows",
        orders_rows: Some(100_000),
        cache_available: true,
    },
    PresetMeta {
        id: "demo_1m",
        label: "Demo · 1M rows",
        orders_rows: Some(1_000_000),
        cache_available: true,
    },
    PresetMeta {
        id: "demo_10m",
        label: "Demo · 10M rows",
        orders_rows: Some(10_000_000),
        cache_available: true,
    },
    PresetMeta {
        id: "rules_catalog",
        label: "Rules catalog (live_tests)",
        orders_rows: None,
        cache_available: true,
    },
];

const DEMO_50_BYTES: &[u8] = include_bytes!("../presets/demo_50.smcache15");
const DEMO_1K_BYTES: &[u8] = include_bytes!("../presets/demo_1k.smcache15");
const DEMO_50K_BYTES: &[u8] = include_bytes!("../presets/demo_50k.smcache15");
const DEMO_100K_BYTES: &[u8] = include_bytes!("../presets/demo_100k.smcache15");
const DEMO_1M_BYTES: &[u8] = include_bytes!("../presets/demo_1m.smcache15");
const DEMO_10M_BYTES: &[u8] = include_bytes!("../presets/demo_10m.smcache15");
const RULES_CATALOG_BYTES: &[u8] = include_bytes!("../presets/rules_catalog.smcache15");

fn decode_once(slot: &'static OnceLock<Baseline>, bytes: &'static [u8]) -> &'static Baseline {
    slot.get_or_init(|| {
        Baseline::from_uncompressed_bytes(bytes)
            .expect("embedded SMCACHE15 preset must decode cleanly")
    })
}

/// Resolve a preset ID to its cached [`Baseline`] instance.
pub fn resolve_preset(preset_id: &str) -> Result<&'static Baseline, String> {
    static NONE: OnceLock<Baseline> = OnceLock::new();
    static DEMO_50: OnceLock<Baseline> = OnceLock::new();
    static DEMO_1K: OnceLock<Baseline> = OnceLock::new();
    static DEMO_50K: OnceLock<Baseline> = OnceLock::new();
    static DEMO_100K: OnceLock<Baseline> = OnceLock::new();
    static DEMO_1M: OnceLock<Baseline> = OnceLock::new();
    static DEMO_10M: OnceLock<Baseline> = OnceLock::new();
    static RULES_CATALOG: OnceLock<Baseline> = OnceLock::new();

    match preset_id {
        "none" => Ok(NONE.get_or_init(Baseline::unavailable)),
        "demo_50" => Ok(decode_once(&DEMO_50, DEMO_50_BYTES)),
        "demo_1k" => Ok(decode_once(&DEMO_1K, DEMO_1K_BYTES)),
        "demo_50k" => Ok(decode_once(&DEMO_50K, DEMO_50K_BYTES)),
        "demo_100k" => Ok(decode_once(&DEMO_100K, DEMO_100K_BYTES)),
        "demo_1m" => Ok(decode_once(&DEMO_1M, DEMO_1M_BYTES)),
        "demo_10m" => Ok(decode_once(&DEMO_10M, DEMO_10M_BYTES)),
        "rules_catalog" => Ok(decode_once(&RULES_CATALOG, RULES_CATALOG_BYTES)),
        other => Err(format!(
            "unknown preset '{other}'; valid presets: {}",
            PRESETS
                .iter()
                .map(|preset| preset.id)
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}
