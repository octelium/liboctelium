// Copyright Octelium Labs, LLC. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::sync::Arc;

use quinn::crypto::rustls::QuicClientConfig;
use rustls::DigitallySignedStruct;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

use crate::errors::{Error, Result};

const ALPN_H3: &[u8] = b"h3";

#[derive(Clone, Debug, Default)]
pub struct TLSOpts {
    pub is_insecure: bool,
    // RootCerts are the PEM-encoded CA certificates that are trusted in
    // addition to those of the OS.
    pub root_certs: Vec<u8>,
}

pub fn get_client_config(opts: &TLSOpts) -> Result<Arc<QuicClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::internal(format!("Could not create the TLS config: {e}")))?;

    let verifier: Arc<dyn ServerCertVerifier> = if opts.is_insecure {
        Arc::new(InsecureVerifier { provider })
    } else {
        Arc::new(Verifier::new(&opts.root_certs, provider)?)
    };

    let mut ret = builder
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    ret.alpn_protocols = vec![ALPN_H3.to_vec()];

    QuicClientConfig::try_from(ret)
        .map(Arc::new)
        .map_err(|e| Error::internal(format!("Could not create the QUIC TLS config: {e}")))
}

fn get_root_certs(pem: &[u8]) -> Result<rustls::RootCertStore> {
    let mut ret = rustls::RootCertStore::empty();

    for cert in CertificateDer::pem_slice_iter(pem) {
        let cert = cert
            .map_err(|e| Error::invalid_argument(format!("Could not parse the root certs: {e}")))?;
        ret.add(cert)
            .map_err(|e| Error::invalid_argument(format!("Invalid root cert: {e}")))?;
    }

    if ret.is_empty() {
        return Err(Error::invalid_argument("Could not find any root cert"));
    }

    Ok(ret)
}

fn get_webpki_verifier(
    roots: rustls::RootCertStore,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>> {
    let ret = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .map_err(|e| Error::internal(format!("Could not create the TLS verifier: {e}")))?;

    Ok(ret)
}

fn get_public_verifier(provider: Arc<CryptoProvider>) -> Result<Arc<dyn ServerCertVerifier>> {
    get_webpki_verifier(
        rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        },
        provider,
    )
}

#[cfg(target_os = "android")]
fn get_os_verifier(provider: Arc<CryptoProvider>) -> Result<Arc<dyn ServerCertVerifier>> {
    get_public_verifier(provider)
}

// get_os_verifier falls back to the public CA certificates if the OS has none.
#[cfg(not(target_os = "android"))]
fn get_os_verifier(provider: Arc<CryptoProvider>) -> Result<Arc<dyn ServerCertVerifier>> {
    match rustls_platform_verifier::Verifier::new(provider.clone()) {
        Ok(ret) => Ok(Arc::new(ret)),
        Err(err) => {
            tracing::warn!("Could not use the CA certificates of the OS: {err}");
            get_public_verifier(provider)
        }
    }
}

// Verifier accepts the certificates that are trusted by either the CA
// certificates of the host or the OS.
#[derive(Debug)]
struct Verifier {
    host: Option<Arc<dyn ServerCertVerifier>>,
    os: Arc<dyn ServerCertVerifier>,
}

impl Verifier {
    fn new(root_certs: &[u8], provider: Arc<CryptoProvider>) -> Result<Verifier> {
        let host = if root_certs.is_empty() {
            None
        } else {
            Some(get_webpki_verifier(
                get_root_certs(root_certs)?,
                provider.clone(),
            )?)
        };

        Ok(Verifier {
            host,
            os: get_os_verifier(provider)?,
        })
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let verify = |verifier: &Arc<dyn ServerCertVerifier>| {
            verifier.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        };

        if let Some(host) = &self.host
            && let Ok(ret) = verify(host)
        {
            return Ok(ret);
        }

        // The OS might need to access the network.
        tokio::task::block_in_place(|| verify(&self.os))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.os.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.os.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.os.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct InsecureVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_ca() -> (rcgen::Issuer<'static, rcgen::KeyPair>, String) {
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap().pem();

        (rcgen::Issuer::new(params, key), cert)
    }

    #[test]
    fn test_get_root_certs() {
        let (_, a) = new_ca();
        let (_, b) = new_ca();
        assert_eq!(get_root_certs(a.as_bytes()).unwrap().len(), 1);
        assert_eq!(get_root_certs((a + &b).as_bytes()).unwrap().len(), 2);

        assert!(get_root_certs(b"").is_err());
        assert!(get_root_certs(b"invalid").is_err());
        assert!(
            get_root_certs(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
                .is_err()
        );
    }

    #[test]
    fn test_verifier() {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let (issuer, ca) = new_ca();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["gw.example.com".to_string()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();

        let verify = |root_certs: &[u8], name: &'static str| {
            Verifier::new(root_certs, provider.clone())
                .unwrap()
                .verify_server_cert(
                    cert.der(),
                    &[],
                    &ServerName::try_from(name).unwrap(),
                    &[],
                    UnixTime::now(),
                )
                .is_ok()
        };

        assert!(verify(ca.as_bytes(), "gw.example.com"));
        assert!(!verify(ca.as_bytes(), "gw.example.org"));
        assert!(!verify(new_ca().1.as_bytes(), "gw.example.com"));
        assert!(!verify(&[], "gw.example.com"));
    }

    #[test]
    fn test_public_verifier() {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        assert!(get_public_verifier(provider).is_ok());
    }
}
