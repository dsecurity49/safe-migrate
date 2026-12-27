//! Opt-in `rustls` TLS configuration and `sslmode` / `sslrootcert` policy for `safe-migrate sync`.
//!
//! Enforces strict TLS on remote `DATABASE_URL` connections while keeping local loopback and
//! Unix-socket connections backwards compatible with `NoTls`.

use anyhow::{Context, Result};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject};
use rustls::{
    CertificateError, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio_postgres_rustls::MakeRustlsConnect;
use zeroize::Zeroizing;

/// Parsed `sslmode` value from a PostgreSQL URI or libpq key=value connection string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestedSslMode {
    Disable,
    Allow,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

impl RequestedSslMode {
    fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "disable" => Ok(Self::Disable),
            "allow" => Ok(Self::Allow),
            "prefer" => Ok(Self::Prefer),
            "require" => Ok(Self::Require),
            "verify-ca" => Ok(Self::VerifyCa),
            "verify-full" => Ok(Self::VerifyFull),
            other => anyhow::bail!(
                "Unsupported sslmode '{other}'. Supported values: disable, allow, prefer, require, verify-ca, verify-full."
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
    let Some((base, raw_query)) = uri.split_once('?') else {
        return Ok((Zeroizing::new(uri.to_string()), ParsedTlsOptions::default()));
    };
    let query = raw_query.split('#').next().unwrap_or(raw_query);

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
        let key = percent_decode(raw_k).trim().to_ascii_lowercase();
        let val = percent_decode(raw_v);
        match key.as_str() {
            "sslmode" => {
                let mode = RequestedSslMode::parse(&val)?;
                options.sslmode = Some(mode);
                let compat = match mode {
                    RequestedSslMode::Disable | RequestedSslMode::Allow => "disable",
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
            let mut s = String::new();
            while i < chars.len() && !chars[i].is_whitespace() {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    s.push(chars[i + 1]);
                    i += 2;
                } else {
                    s.push(chars[i]);
                    i += 1;
                }
            }
            s
        };

        let key: String = chars[token_start..key_end].iter().collect();
        match key.to_ascii_lowercase().as_str() {
            "sslmode" => {
                let mode = RequestedSslMode::parse(&val)?;
                options.sslmode = Some(mode);
                let compat = match mode {
                    RequestedSslMode::Disable | RequestedSslMode::Allow => "disable",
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

fn load_root_store(sslrootcert: Option<&Path>) -> Result<RootCertStore> {
    let mut root_store = RootCertStore::empty();
    let use_system = sslrootcert.is_none_or(|p| p == Path::new("system"));

    if !use_system && let Some(cert_path) = sslrootcert {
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

    Ok(root_store)
}

/// Verifies CA chain, expiry, EKU, and handshake signatures via `WebPkiServerVerifier`,
/// ignoring only server hostname mismatch (`sslmode=verify-ca`).
#[derive(Debug)]
struct VerifyCaOnlyVerifier {
    inner: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for VerifyCaOnlyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(verified) => Ok(verified),
            Err(RustlsError::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            Err(err) => Err(err),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Encrypts TLS without CA or hostname verification (`sslmode=require` without `sslrootcert`),
/// while still validating TLS 1.2/1.3 handshake signatures.
#[derive(Debug)]
struct RequireNoVerifyVerifier {
    supported: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for RequireNoVerifyVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

/// Builds a `MakeRustlsConnect` backed by `ring` matching PostgreSQL `sslmode` semantics:
/// - `verify-full`: full CA + hostname verification
/// - `verify-ca` (or `require` with explicit `sslrootcert`): CA verification without hostname check
/// - `require` (without `sslrootcert`): encrypted TLS without CA/hostname verification
pub(crate) fn build_rustls_connector(
    sslmode: RequestedSslMode,
    sslrootcert: Option<&Path>,
) -> Result<MakeRustlsConnect> {
    // Use `ring` to keep cross-platform release builds free of CMake/NASM toolchains.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .context("Failed to configure TLS protocol versions")?;

    let config = match sslmode {
        RequestedSslMode::VerifyFull => {
            let root_store = load_root_store(sslrootcert)?;
            builder
                .with_root_certificates(root_store)
                .with_no_client_auth()
        }
        RequestedSslMode::VerifyCa => {
            let root_store = Arc::new(load_root_store(sslrootcert)?);
            let inner = WebPkiServerVerifier::builder_with_provider(root_store, provider)
                .build()
                .context("Failed to construct TLS CA verifier")?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(VerifyCaOnlyVerifier { inner }))
                .with_no_client_auth()
        }
        RequestedSslMode::Require | RequestedSslMode::Prefer | RequestedSslMode::Allow => {
            if sslrootcert.is_some() {
                let root_store = Arc::new(load_root_store(sslrootcert)?);
                let inner = WebPkiServerVerifier::builder_with_provider(root_store, provider)
                    .build()
                    .context("Failed to construct TLS CA verifier")?;
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(VerifyCaOnlyVerifier { inner }))
                    .with_no_client_auth()
            } else {
                let supported = provider.signature_verification_algorithms;
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(RequireNoVerifyVerifier {
                        supported,
                    }))
                    .with_no_client_auth()
            }
        }
        RequestedSslMode::Disable => {
            unreachable!("build_rustls_connector is never called for sslmode=disable")
        }
    };

    Ok(MakeRustlsConnect::new(config))
}
