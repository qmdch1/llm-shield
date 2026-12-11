//! The TLS crypto provider of every Shield component: the listeners (API,
//! admin, cluster), the outbound clients (upstream, JWKS, webhooks, SIEM,
//! guard, model downloads) and the tests.
//!
//! One function chooses it, so that a change of provider (another
//! implementation, a validated module) is a change of this file and of the
//! `rustls` features in the workspace manifest, not of twenty call sites.
//!
//! # Why *ring*
//!
//! rustls can run on *ring* or on aws-lc-rs. Shield uses *ring*: it builds
//! with a C compiler alone on every target Shield ships for (static musl
//! included), where aws-lc-rs brings a much larger C library and its own
//! build requirements.
//!
//! rustls 0.23.48 marks the *ring* provider deprecated because it has no
//! post-quantum key exchange (X25519MLKEM768). That is a missing feature,
//! not a weakness of what it does offer: TLS 1.3 and 1.2 with ECDHE
//! (X25519, P-256, P-384) and AEAD suites only. The deprecation is
//! acknowledged here, in one place; everything else calls
//! [`crypto_provider`].

#![forbid(unsafe_code)]

use std::sync::Arc;

use rustls::crypto::CryptoProvider;

/// The provider (cipher suites, key exchange groups, signature
/// verification, randomness) Shield builds every TLS configuration with.
pub fn crypto_provider() -> CryptoProvider {
    // See the crate docs: deprecated for lacking post-quantum key
    // exchange, which Shield does not offer yet.
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider()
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
        assert!(!p.kx_groups.is_empty());
        for group in &p.kx_groups {
            let name = format!("{:?}", group.name());
            assert!(
                ["X25519", "secp256r1", "secp384r1"].contains(&name.as_str()),
                "{name}"
            );
        }
    }

    #[test]
    fn installing_twice_is_harmless() {
        install_crypto_provider();
        install_crypto_provider();
        assert!(CryptoProvider::get_default().is_some());
    }
}
