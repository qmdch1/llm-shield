//! The TLS crypto provider of every Shield component: the listeners (API,
//! admin, cluster), the outbound clients (upstream, JWKS, webhooks, SIEM,
//! guard, model downloads) and the tests.
//!
//! One function chooses it, so that a change of provider (another
//! implementation, a validated module) is a change of this file and of the
//! `rustls` features in the workspace manifest, not of twenty call sites.
//!
//! # Why aws-lc-rs
//!
//! rustls can run on *ring* or on aws-lc-rs. Shield uses aws-lc-rs because
//! it has the hybrid post-quantum key exchange X25519MLKEM768 (ML-KEM-768
//! combined with X25519): traffic recorded today cannot be decrypted later
//! by whoever gets a quantum computer, as long as either half holds. *ring*
//! has no ML-KEM, and rustls 0.23.48 marks its provider deprecated for that
//! reason.
//!
//! # Key exchange groups
//!
//! In order of preference: X25519MLKEM768, then the classical X25519,
//! P-256 and P-384 Shield offered before. A peer that knows
//! X25519MLKEM768 (current browsers, curl and OpenSSL 3.5+, rustls) gets
//! it; a classical-only peer gets X25519 (or a NIST curve) as before, with
//! no extra round trip in the usual case: a rustls client sends an X25519
//! key share next to the hybrid one, and a server that does not know the
//! hybrid picks the classical share. The classical groups stay in the same
//! order as before (aws-lc-rs's own default puts P-384 ahead of X25519).
//! Cipher suites are aws-lc-rs's defaults: AEAD only (AES-GCM,
//! ChaCha20-Poly1305), TLS 1.3 and 1.2 with ECDHE.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};

/// The key exchange groups Shield offers, most preferred first (see the
/// crate docs).
pub const KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx_group::X25519MLKEM768,
    kx_group::X25519,
    kx_group::SECP256R1,
    kx_group::SECP384R1,
];

/// The provider (cipher suites, key exchange groups, signature
/// verification, randomness) Shield builds every TLS configuration with.
pub fn crypto_provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: KX_GROUPS.to_vec(),
        ..aws_lc_rs::default_provider()
    }
}

/// [`crypto_provider`] behind an `Arc`, as the rustls builders take it.
pub fn shared_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(crypto_provider())
}

/// Installs [`crypto_provider`] as the process-wide default (a no-op when a
/// provider is already installed). reqwest is built with
/// `rustls-no-provider`: it takes the process default and panics when there
/// is none, so every crate that builds an HTTP client calls this first.
pub fn install_crypto_provider() {
    let _ = crypto_provider().install_default();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_provider_offers_only_aead_suites_and_ecdhe_groups() {
        let p = crypto_provider();
        assert!(!p.cipher_suites.is_empty());
        for suite in &p.cipher_suites {
            let name = format!("{:?}", suite.suite());
            assert!(
                name.contains("GCM") || name.contains("CHACHA20_POLY1305"),
                "{name}"
            );
        }
        let names: Vec<String> = p
            .kx_groups
            .iter()
            .map(|g| format!("{:?}", g.name()))
            .collect();
        assert_eq!(
            names,
            ["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"],
            "post-quantum hybrid first, then the classical ECDHE groups"
        );
    }

    #[test]
    fn installing_twice_is_harmless() {
        install_crypto_provider();
        install_crypto_provider();
        assert!(CryptoProvider::get_default().is_some());
    }
}
