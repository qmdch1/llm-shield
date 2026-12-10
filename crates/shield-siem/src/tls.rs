//! TLS client configuration of a `transport: tls` target. The collector's
//! certificate is always verified.

use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use shield_config::SiemTarget;
use tokio_rustls::TlsConnector;

use crate::SiemError;

/// What a TLS sender connects with.
#[derive(Clone)]
pub(crate) struct TlsClient {
    pub(crate) connector: TlsConnector,
    pub(crate) server_name: ServerName<'static>,
}

/// The operating system's trust store, loaded once for all targets.
#[derive(Default)]
pub(crate) struct SystemRoots(Option<Arc<RootCertStore>>);

impl SystemRoots {
    fn load(&mut self) -> Result<Arc<RootCertStore>, String> {
        if let Some(roots) = &self.0 {
            return Ok(roots.clone());
        }
        let found = rustls_native_certs::load_native_certs();
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(found.certs);
        if roots.is_empty() {
            let why = found
                .errors
                .first()
                .map(|e| format!(": {e}"))
                .unwrap_or_default();
            return Err(format!(
                "the system trust store holds no usable certificate{why}; set tls.ca"
            ));
        }
        let roots = Arc::new(roots);
        self.0 = Some(roots.clone());
        Ok(roots)
    }
}

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs = CertificateDer::pem_file_iter(path)
        .and_then(|found| found.collect::<Result<Vec<_>, _>>())
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("no certificate in {}", path.display()));
    }
    Ok(certs)
}

pub(crate) fn client(
    target: &SiemTarget,
    label: &str,
    host: &str,
    system: &mut SystemRoots,
) -> Result<TlsClient, SiemError> {
    let settings = target.tls.clone().unwrap_or_default();
    let fail = |message: String| SiemError::Tls {
        target: label.to_string(),
        message,
    };

    let name = settings.server_name.as_deref().unwrap_or(host);
    let server_name =
        ServerName::try_from(name.to_string()).map_err(|_| SiemError::ServerName {
            target: label.to_string(),
            name: name.to_string(),
        })?;

    let roots = match &settings.ca {
        Some(path) => {
            let mut roots = RootCertStore::empty();
            for cert in certificates(path).map_err(fail)? {
                roots
                    .add(cert)
                    .map_err(|e| fail(format!("bad CA certificate in {}: {e}", path.display())))?;
            }
            Arc::new(roots)
        }
        None => system.load().map_err(fail)?,
    };

    let builder =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| fail(format!("TLS setup: {e}")))?
            .with_root_certificates(roots);
    let config = match (&settings.client_cert, &settings.client_key) {
        (None, None) => builder.with_no_client_auth(),
        (Some(cert), Some(key)) => {
            let certs = certificates(cert).map_err(fail)?;
            let key = PrivateKeyDer::from_pem_file(key)
                .map_err(|e| fail(format!("cannot read {}: {e}", key.display())))?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| fail(format!("client certificate: {e}")))?
        }
        _ => {
            return Err(fail(
                "client_cert and client_key must be set together".into(),
            ))
        }
    };
    Ok(TlsClient {
        connector: TlsConnector::from(Arc::new(config)),
        server_name,
    })
}
