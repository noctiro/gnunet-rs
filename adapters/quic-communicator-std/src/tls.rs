//! Explicit TLS configuration for GNUnet's untrusted QUIC transport profiles.
//!
//! The pinned communicators accept transport certificates without WebPKI trust.
//! Rustls still verifies the actual TLS handshake signature with that certificate
//! before completing its handshake. The raw public peer proposal remains a claim;
//! this configuration cannot authenticate a GNUnet peer. HOSTLIST HTTPS uses its
//! own hostname/CA policy and does not consume this module.
#[cfg(any(feature = "embedded-config", test))]
use rustls::pki_types::PrivateKeyDer;
use rustls::{
    ClientConfig, DigitallySignedStruct, Error, ServerConfig, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::ParsedCertificate,
    sign::{CertifiedKey, SingleCertAndKey},
};
use std::{fmt, sync::Arc};

struct UntrustedTransportCertificate {
    provider: Arc<CryptoProvider>,
}
impl fmt::Debug for UntrustedTransportCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GNUnetTransportCertificatePolicy")
            .finish_non_exhaustive()
    }
}
impl ServerCertVerifier for UntrustedTransportCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // Certificate-chain acceptance is the explicit GNUnet transport policy.
        // Parse the leaf here; the separate signature callbacks below verify
        // real possession of its TLS key. No CA, hostname, validity, PILS or
        // GNUnet identity authentication follows from this policy acceptance.
        ParsedCertificate::try_from(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // Required by the Rustls trait; these configurations select TLS1.3 only.
        verify_tls12_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Build a TLS1.3 client using the explicit GNUnet untrusted-certificate policy
/// and this caller's actual crypto provider. No process-global provider or trust
/// store is installed. The endpoint applies the application and resumption policy.
pub(super) fn client(provider: Arc<CryptoProvider>) -> Result<ClientConfig, Error> {
    let verifier = Arc::new(UntrustedTransportCertificate {
        provider: Arc::clone(&provider),
    });
    Ok(ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

/// Build a TLS1.3 server from an explicitly owned certificate chain/private key.
/// Rustls checks actual key loading and certificate/key correspondence; failures
/// propagate without a successful configuration. This function does not read a
/// key file, generate credentials, use PILS secrets or emit credential bytes.
#[cfg(any(feature = "embedded-config", test))]
pub(super) fn server(
    provider: Arc<CryptoProvider>,
    certificates: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, Error> {
    server_with(provider, |provider| {
        CertifiedKey::from_der(certificates, key, provider)
    })
}

#[cfg(feature = "fresh-tls")]
pub(super) fn server_with_generated_key(
    provider: Arc<CryptoProvider>,
    certificate: CertificateDer<'static>,
    key: gnunet_rustls_provider::certificate::P256Key,
) -> Result<ServerConfig, Error> {
    server_with(provider, |_| {
        let certified = CertifiedKey::new(
            vec![certificate],
            gnunet_rustls_provider::certificate::into_tls_signing_key(key),
        );
        certified.keys_match()?;
        Ok(certified)
    })
}

fn server_with(
    provider: Arc<CryptoProvider>,
    certify: impl FnOnce(&CryptoProvider) -> Result<CertifiedKey, Error>,
) -> Result<ServerConfig, Error> {
    let builder = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth();
    let certified = certify(builder.crypto_provider())?;
    Ok(builder.with_cert_resolver(Arc::new(SingleCertAndKey::from(certified))))
}
