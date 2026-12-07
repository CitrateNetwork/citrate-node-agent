//! The one TLS crypto provider for every outbound HTTPS dial in the node agent
//! (federation crypto profile P-TLS, ADR-2026-11-27; owner rule: post-quantum in transit like
//! the chain).
//!
//! Every client here is reqwest 0.12 built with `rustls-tls` through [`crate::outbound`] (chain
//! RPC reads, the IPFS gateway weight fetch, the inference adapter, the supervision client). None
//! is given a provider: reqwest takes the process default and otherwise falls back to `ring`,
//! which offers X25519, P-256 and P-384 only. [`install`] runs first thing in the `node-agent`
//! binary's `main`, before any client exists, and every client after it uses this provider:
//!
//! - rustls's `aws-lc-rs` backend;
//! - key exchange groups, in offer order: **X25519MLKEM768** (ML-KEM-768, FIPS 203, combined with
//!   X25519), then X25519, P-256, P-384 as the transition fallback (ADR X-TLS-FALLBACK). A TLS 1.3
//!   server that supports the hybrid group selects it on the first flight;
//! - TLS 1.3 only, with the AES-GCM suites of SP 800-52 Rev. 2. No TLS 1.2 suite is in the
//!   provider, so TLS 1.2 is never offered (P-TLS: "TLS 1.2 and below are refused").
//!
//! Certificate verification is not touched: each client keeps its webpki roots.
//!
//! `CITRATE_TLS_CLASSICAL_ONLY=1` drops the post-quantum groups. It exists only to diagnose a
//! middlebox that drops large ClientHellos, and says so on stderr every time a process uses it
//! (the same switch, with the same meaning, as citrate-core's and citrate-agent-runtime's
//! providers; one federation policy, one copy per workspace until citrate-pqc carries it).

use std::sync::OnceLock;

use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use rustls::{NamedGroup, SupportedCipherSuite};

/// The diagnostic switch that drops the post-quantum groups (exactly `1`; anything else is off).
pub const CLASSICAL_ONLY_ENV: &str = "CITRATE_TLS_CLASSICAL_ONLY";

/// The key exchange groups offered, in order. The hybrid group is first.
fn kx_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP256R1,
        aws_lc_rs::kx_group::SECP384R1,
    ]
}

fn cipher_suites() -> Vec<SupportedCipherSuite> {
    vec![
        aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ]
}

/// Whether `value` (of [`CLASSICAL_ONLY_ENV`]) turns the post-quantum groups off.
pub fn classical_only_from(value: Option<&str>) -> bool {
    value.map(str::trim) == Some("1")
}

/// Whether `g` is a post-quantum (ML-KEM, alone or hybrid) key exchange group.
pub fn is_post_quantum(g: NamedGroup) -> bool {
    matches!(
        g,
        NamedGroup::X25519MLKEM768
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::MLKEM512
            | NamedGroup::MLKEM768
            | NamedGroup::MLKEM1024
    )
}

/// The provider, with (`classical_only = false`) or without the post-quantum groups.
pub fn provider_for(classical_only: bool) -> CryptoProvider {
    let mut kx = kx_groups();
    if classical_only {
        kx.retain(|g| !is_post_quantum(g.name()));
    }
    CryptoProvider {
        cipher_suites: cipher_suites(),
        kx_groups: kx,
        ..aws_lc_rs::default_provider()
    }
}

/// The provider for this process: hybrid first, unless the diagnostic switch is set.
pub fn provider() -> CryptoProvider {
    let classical = classical_only_from(std::env::var(CLASSICAL_ONLY_ENV).ok().as_deref());
    if classical {
        eprintln!(
            "[tls] {CLASSICAL_ONLY_ENV}=1: post-quantum key exchange is OFF for this process \
             (diagnostic only; unset it to restore X25519MLKEM768)"
        );
    }
    provider_for(classical)
}

/// Another crate installed a process-default provider before [`install`] ran, so this process
/// cannot promise its clients the post-quantum provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForeignProvider;

impl std::fmt::Display for ForeignProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a foreign TLS crypto provider was installed before the post-quantum one")
    }
}

impl std::error::Error for ForeignProvider {}

static INSTALL: OnceLock<Result<(), ForeignProvider>> = OnceLock::new();

/// Install [`provider`] as the process default, once per process. Later calls return the first
/// call's outcome. A provider installed by someone else first is an error: the caller exits
/// rather than run clients on a provider it did not choose (no silent downgrade).
pub fn install() -> Result<(), ForeignProvider> {
    *INSTALL.get_or_init(|| provider().install_default().map_err(|_| ForeignProvider))
}

/// [`install`] for a binary's `main`: on a foreign provider, print why and exit 1 before any
/// client can be built.
pub fn install_or_exit(program: &str) {
    if let Err(e) = install() {
        eprintln!("{program}: {e}; refusing to start");
        std::process::exit(1);
    }
}
