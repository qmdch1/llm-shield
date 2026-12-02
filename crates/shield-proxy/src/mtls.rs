//! mTLS client identity (D2): identities extracted from a verified client
//! certificate, attached to every request of the connection.

use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

/// Identities of the verified client certificate of a connection
/// (request extension `Arc<ClientCert>`). Order: SAN emails, SAN DNS
/// names, SAN URIs, subject CNs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientCert {
    pub identities: Vec<String>,
}

impl ClientCert {
    /// Parses the end-entity certificate (DER). The chain has already been
    /// verified by rustls; `None` only if the DER cannot be parsed.
    pub fn from_der(der: &[u8]) -> Option<Self> {
        let (_, cert) = X509Certificate::from_der(der).ok()?;
        let mut emails = Vec::new();
        let mut dns = Vec::new();
        let mut uris = Vec::new();
        if let Ok(Some(san)) = cert.subject_alternative_name() {
            for n in &san.value.general_names {
                match n {
                    GeneralName::RFC822Name(s) => emails.push(s.to_string()),
                    GeneralName::DNSName(s) => dns.push(s.to_string()),
                    GeneralName::URI(s) => uris.push(s.to_string()),
                    _ => {}
                }
            }
        }
        let cns = cert
            .subject()
            .iter_common_name()
            .filter_map(|cn| cn.as_str().ok().map(str::to_string));
        let identities = emails
            .into_iter()
            .chain(dns)
            .chain(uris)
            .chain(cns)
            .filter(|s| !s.is_empty())
            .collect();
        Some(Self { identities })
    }

    /// The first identity in certificate order that is in `allowed`
    /// (any identity when `allowed` is empty).
    pub fn allowed_identity(&self, allowed: &[String]) -> Option<&str> {
        self.identities
            .iter()
            .find(|i| allowed.is_empty() || allowed.iter().any(|a| a == *i))
            .map(String::as_str)
    }
}
