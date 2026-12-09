//! Opt-in `rustls` TLS configuration and `sslmode` / `sslrootcert` policy for `safe-migrate sync`.
//!
//! Enforces strict TLS on remote `DATABASE_URL` connections while keeping local loopback and
//! Unix-socket connections backwards compatible with `NoTls`.

use anyhow::{Context, Result};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio_postgres_rustls::MakeRustlsConnect;
use zeroize::Zeroizing;

/// Parsed `sslmode` value from a PostgreSQL URI or libpq key=value connection string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestedSslMode {
    Disable,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

impl RequestedSslMode {
    fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "disable" => Ok(Self::Disable),
            "prefer" => Ok(Self::Prefer),
            "require" => Ok(Self::Require),
            "verify-ca" => Ok(Self::VerifyCa),
            "verify-full" => Ok(Self::VerifyFull),
            other => anyhow::bail!(
                "Unsupported sslmode '{other}'. Supported values: disable, prefer, require, verify-ca, verify-full."
            ),
        }
    }

    pub(crate) fn requires_tls(self) -> bool {
        matches!(self, Self::Require | Self::VerifyCa | Self::VerifyFull)
    }
}

/// TLS options extracted from a PostgreSQL connection string prior to `postgres::Config` parsing.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct ParsedTlsOptions {
    pub(crate) sslmode: Option<RequestedSslMode>,
    pub(crate) sslrootcert: Option<PathBuf>,
}

/// Extracts `sslmode` and `sslrootcert` from either a `postgres://` URI or a libpq key=value
/// connection string, returning a normalized string compatible with `postgres::Config::from_str`
/// (which only recognizes `disable`, `prefer`, and `require` and rejects `sslrootcert`).
///
/// Never echoes the raw connection string or credentials in errors.
pub(crate) fn extract_tls_options(db_url: &str) -> Result<(Zeroizing<String>, ParsedTlsOptions)> {
    let trimmed = db_url.trim();
    if trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://") {
        extract_uri_tls_options(trimmed)
    } else {
        extract_kv_tls_options(trimmed)
    }
}

fn extract_uri_tls_options(uri: &str) -> Result<(Zeroizing<String>, ParsedTlsOptions)> {
    let Some((base, query)) = uri.split_once('?') else {
        return Ok((Zeroizing::new(uri.to_string()), ParsedTlsOptions::default()));
    };

    let mut options = ParsedTlsOptions::default();
    let mut kept_params: Vec<String> = Vec::new();

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let Some((raw_k, raw_v)) = pair.split_once('=') else {
            kept_params.push(pair.to_string());
            continue;
        };
        let key = raw_k.trim().to_ascii_lowercase();
        let val = percent_decode(raw_v);
        match key.as_str() {
            "sslmode" => {
                let mode = RequestedSslMode::parse(&val)?;
                options.sslmode = Some(mode);
                let compat = match mode {
                    RequestedSslMode::Disable => "disable",
                    RequestedSslMode::Prefer => "prefer",
                    RequestedSslMode::Require
                    | RequestedSslMode::VerifyCa
                    | RequestedSslMode::VerifyFull => "require",
                };
                kept_params.push(format!("sslmode={compat}"));
            }
            "sslrootcert" => {
                if val.trim().is_empty() {
                    anyhow::bail!("sslrootcert must not be empty");
                }
                options.sslrootcert = Some(PathBuf::from(val));
            }
            _ => kept_params.push(pair.to_string()),
        }
    }

    let normalized = if kept_params.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", kept_params.join("&"))
    };
    Ok((Zeroizing::new(normalized), options))
}

fn extract_kv_tls_options(kv: &str) -> Result<(Zeroizing<String>, ParsedTlsOptions)> {
    let mut options = ParsedTlsOptions::default();
    let mut kept_parts: Vec<String> = Vec::new();
    let chars: Vec<char> = kv.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let token_start = i;
        while i < chars.len() && chars[i] != '=' && !chars[i].is_whitespace() {
            i += 1;
        }
        let key_end = i;
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() || chars[i] != '=' {
            // Preserve malformed token for postgres::Config to report.
            kept_parts.push(chars[token_start..i].iter().collect());
            continue;
        }
        i += 1; // skip '='
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }

        let val = if i < chars.len() && chars[i] == '\'' {
            i += 1;
            let mut s = String::new();
            while i < chars.len() {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    s.push(chars[i + 1]);
                    i += 2;
                } else if chars[i] == '\'' {
                    i += 1;
                    break;
                } else {
                    s.push(chars[i]);
                    i += 1;
                }
            }
            s
        } else {
            let val_start = i;
            while i < chars.len() && !chars[i].is_whitespace() {
                i += 1;
            }
            chars[val_start..i].iter().collect()
        };

        let key: String = chars[token_start..key_end].iter().collect();
        match key.to_ascii_lowercase().as_str() {
            "sslmode" => {
                let mode = RequestedSslMode::parse(&val)?;
                options.sslmode = Some(mode);
                let compat = match mode {
                    RequestedSslMode::Disable => "disable",
                    RequestedSslMode::Prefer => "prefer",
                    RequestedSslMode::Require
                    | RequestedSslMode::VerifyCa
                    | RequestedSslMode::VerifyFull => "require",
                };
                kept_parts.push(format!("sslmode={compat}"));
            }
            "sslrootcert" => {
                if val.trim().is_empty() {
                    anyhow::bail!("sslrootcert must not be empty");
                }
                options.sslrootcert = Some(PathBuf::from(val));
            }
            _ => {
                kept_parts.push(chars[token_start..i].iter().collect());
            }
        }
    }

    Ok((Zeroizing::new(kept_parts.join(" ")), options))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Builds a `MakeRustlsConnect` backed by `ring` and trusted root certificates
/// (explicit `sslrootcert` PEM bundle when specified, otherwise `webpki-roots`
/// combined with the operating system's native root store).
pub(crate) fn build_rustls_connector(sslrootcert: Option<&Path>) -> Result<MakeRustlsConnect> {
    let mut root_store = RootCertStore::empty();

    if let Some(cert_path) = sslrootcert {
        let certs = CertificateDer::pem_file_iter(cert_path)
            .with_context(|| format!("Failed to open sslrootcert file: {}", cert_path.display()))?;
        let mut loaded = 0usize;
        for cert in certs {
            let der = cert.with_context(|| {
                format!(
                    "Failed to parse PEM certificate in sslrootcert: {}",
                    cert_path.display()
                )
            })?;
            root_store
                .add(der)
                .context("Failed to add certificate from sslrootcert to TLS trust store")?;
            loaded += 1;
        }
        if loaded == 0 {
            anyhow::bail!(
                "No valid PEM certificates found in sslrootcert file: {}",
                cert_path.display()
            );
        }
    } else {
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = root_store.add(cert);
        }
    }

    // Use `ring` to keep cross-platform release builds free of CMake/NASM toolchains.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("Failed to configure TLS protocol versions")?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    Ok(MakeRustlsConnect::new(config))
}
