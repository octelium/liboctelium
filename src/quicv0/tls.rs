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
    // addition to the public ones.
    pub root_certs: Vec<u8>,
}

pub fn get_client_config(opts: &TLSOpts) -> Result<Arc<QuicClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::internal(format!("Could not create the TLS config: {e}")))?;

    let mut ret = if opts.is_insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier { provider }))
            .with_no_client_auth()
    } else {
        builder
            .with_root_certificates(get_root_certs(&opts.root_certs)?)
            .with_no_client_auth()
    };

    ret.alpn_protocols = vec![ALPN_H3.to_vec()];

    QuicClientConfig::try_from(ret)
        .map(Arc::new)
        .map_err(|e| Error::internal(format!("Could not create the QUIC TLS config: {e}")))
}

fn get_root_certs(pem: &[u8]) -> Result<rustls::RootCertStore> {
    let mut ret = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };

    if pem.is_empty() {
        return Ok(ret);
    }

    let mut n = 0;
    for cert in CertificateDer::pem_slice_iter(pem) {
        let cert = cert
            .map_err(|e| Error::invalid_argument(format!("Could not parse the root certs: {e}")))?;
        ret.add(cert)
            .map_err(|e| Error::invalid_argument(format!("Invalid root cert: {e}")))?;
        n += 1;
    }

    if n == 0 {
        return Err(Error::invalid_argument("Could not find any root cert"));
    }

    Ok(ret)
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

    #[test]
    fn test_get_root_certs() {
        let n = webpki_roots::TLS_SERVER_ROOTS.len();
        assert_eq!(get_root_certs(&[]).unwrap().len(), n);

        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap().pem();
        assert_eq!(get_root_certs(cert.as_bytes()).unwrap().len(), n + 1);

        assert!(get_root_certs(b"invalid").is_err());
        assert!(
            get_root_certs(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
                .is_err()
        );
    }
}
