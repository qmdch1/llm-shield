//! Which key exchange group a handshake ends up with, for Shield on either
//! side: as a server (the API, admin and cluster listeners) and as a client
//! (upstream, SIEM, cluster peers). The configurations are built the way
//! Shield builds them (`builder_with_provider` with
//! `shield_tls::shared_crypto_provider`); the handshakes run in memory.
//!
//! What must hold: a peer that knows X25519MLKEM768 gets it, and a
//! classical-only peer still connects, with a classical group.

use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig,
    ServerConnection, SupportedProtocolVersion,
};

const BOTH: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13, &rustls::version::TLS12];
const TLS12_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];

struct Cert {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

fn cert() -> Cert {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    Cert {
        chain: vec![cert.der().clone()],
        key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    }
}

/// A peer that is not Shield: aws-lc-rs with only `groups`.
fn other(groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: groups.to_vec(),
        ..aws_lc_rs::default_provider()
    })
}

fn server(provider: Arc<CryptoProvider>, cert: &Cert) -> Arc<ServerConfig> {
    Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(BOTH)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(cert.chain.clone(), cert.key.clone_key())
            .unwrap(),
    )
}

fn client(
    provider: Arc<CryptoProvider>,
    versions: &[&'static SupportedProtocolVersion],
    cert: &Cert,
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(cert.chain[0].clone()).unwrap();
    Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Runs the handshake; returns the group and version both sides agreed on.
fn handshake(
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
) -> (NamedGroup, ProtocolVersion) {
    let mut c = ClientConnection::new(client, "localhost".try_into().unwrap()).unwrap();
    let mut s = ServerConnection::new(server).unwrap();
    for _ in 0..10 {
        let mut buf = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            s.read_tls(&mut rd).unwrap();
            s.process_new_packets().expect("server");
        }
        let mut buf = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            c.read_tls(&mut rd).unwrap();
            c.process_new_packets().expect("client");
        }
        if !c.is_handshaking() && !s.is_handshaking() {
            let group = c.negotiated_key_exchange_group().unwrap().name();
            assert_eq!(s.negotiated_key_exchange_group().unwrap().name(), group);
            let version = c.protocol_version().unwrap();
            assert_eq!(s.protocol_version(), Some(version));
            return (group, version);
        }
    }
    panic!("the handshake did not finish");
}

#[test]
fn shield_server_gives_a_post_quantum_client_x25519mlkem768() {
    let cert = cert();
    // rustls's own default client: X25519MLKEM768 first.
    let pq = Arc::new(aws_lc_rs::default_provider());
    let got = handshake(
        client(pq, BOTH, &cert),
        server(shield_tls::shared_crypto_provider(), &cert),
    );
    assert_eq!(got, (NamedGroup::X25519MLKEM768, ProtocolVersion::TLSv1_3));
}

#[test]
fn shield_server_still_accepts_classical_only_clients() {
    let cert = cert();
    let shield = server(shield_tls::shared_crypto_provider(), &cert);
    for (groups, want) in [
        (&[kx_group::X25519][..], NamedGroup::X25519),
        (&[kx_group::SECP256R1][..], NamedGroup::secp256r1),
        (&[kx_group::SECP384R1][..], NamedGroup::secp384r1),
    ] {
        let got = handshake(client(other(groups), BOTH, &cert), shield.clone());
        assert_eq!(got, (want, ProtocolVersion::TLSv1_3));
    }
    // TLS 1.2 has no hybrid groups: a 1.2-only client offering every group
    // gets P-384 (rustls ranks it above X25519 and P-256 since 0.23.49).
    let got = handshake(
        client(shield_tls::shared_crypto_provider(), TLS12_ONLY, &cert),
        shield,
    );
    assert_eq!(got, (NamedGroup::secp384r1, ProtocolVersion::TLSv1_2));
}

#[test]
fn shield_client_uses_x25519mlkem768_with_a_post_quantum_server() {
    let cert = cert();
    let got = handshake(
        client(shield_tls::shared_crypto_provider(), BOTH, &cert),
        server(Arc::new(aws_lc_rs::default_provider()), &cert),
    );
    assert_eq!(got, (NamedGroup::X25519MLKEM768, ProtocolVersion::TLSv1_3));
}

#[test]
fn shield_client_still_connects_to_classical_only_servers() {
    let cert = cert();
    let shield = shield_tls::shared_crypto_provider();
    // X25519: answered from the classical key share Shield sends next to
    // the hybrid one. P-256 / P-384: the server asks for another key share
    // (HelloRetryRequest), which costs a round trip but works.
    for (groups, want) in [
        (&[kx_group::X25519][..], NamedGroup::X25519),
        (&[kx_group::SECP256R1][..], NamedGroup::secp256r1),
        (&[kx_group::SECP384R1][..], NamedGroup::secp384r1),
    ] {
        let got = handshake(
            client(shield.clone(), BOTH, &cert),
            server(other(groups), &cert),
        );
        assert_eq!(got, (want, ProtocolVersion::TLSv1_3));
    }
}
