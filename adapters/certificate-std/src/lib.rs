//! Local P-256 signing keys and self-signed X.509 credentials.
#![forbid(unsafe_code)]
use getrandom::SysRng;
use p256::{
    Sec1Point,
    ecdsa::{Signature, SigningKey, signature::RandomizedSigner},
    elliptic_curve::Generate,
    pkcs8::{EncodePrivateKey, SecretDocument},
};
use rcgen::{Certificate, CertificateParams, KeyIdMethod, PublicKeyData, SerialNumber};
use sha2::{Digest, Sha256};
use std::fmt;

#[cfg(feature = "files")]
mod transport_files;
#[cfg(feature = "files")]
pub use transport_files::{
    GeneratedTransportCredentials, TRANSPORT_CERTIFICATE_BYTES, TRANSPORT_KEY_BYTES,
    create_transport_credentials, initialize_quic_credentials, recover_transport_credentials,
};

/// Encode a public X.509 certificate with its standard PEM label.
#[cfg(feature = "pem")]
pub fn certificate_pem(certificate: &Certificate) -> Result<String, pem_rfc7468::Error> {
    pem_rfc7468::encode_string(
        "CERTIFICATE",
        pem_rfc7468::LineEnding::LF,
        certificate.der(),
    )
}

/// An owned P-256 certificate key generated with the operating-system RNG.
pub struct P256Key {
    signing: SigningKey,
    public: Sec1Point,
}

impl fmt::Debug for P256Key {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.debug_struct("P256Key").finish_non_exhaustive()
    }
}

impl P256Key {
    /// Generate an independent P-256 key.
    pub fn generate() -> Result<Self, rcgen::Error> {
        let signing = SigningKey::try_generate_from_rng(&mut SysRng)
            .map_err(|_| rcgen::Error::RemoteKeyError)?;
        let public = signing.verifying_key().to_sec1_point(false);
        Ok(Self { signing, public })
    }

    /// Borrow the uncompressed SEC1 public point for this signing key.
    pub fn public_point(&self) -> &[u8] {
        self.public.as_bytes()
    }

    /// Transfer the original signing key without exporting private key bytes.
    #[must_use]
    pub fn into_signing_key(self) -> SigningKey {
        self.signing
    }

    /// The positive, nonzero X.509 serial used for a certificate for this key.
    pub fn serial_number(&self) -> [u8; 20] {
        let mut bytes = truncated_sha256(self.public_point());
        bytes[0] &= 0x7f;
        if bytes == [0; 20] {
            bytes[19] = 1;
        }
        bytes
    }

    /// Export the original key in a zeroizing PKCS#8 document.
    pub fn pkcs8(&self) -> Result<SecretDocument, rcgen::Error> {
        self.signing
            .to_pkcs8_der()
            .map_err(|_| rcgen::Error::CouldNotParseKeyPair)
    }

    /// Encode the original private key as PKCS#8 PEM in a zeroizing buffer.
    #[cfg(feature = "pem")]
    pub fn pkcs8_pem(&self) -> Result<zeroize::Zeroizing<String>, p256::pkcs8::Error> {
        self.signing.to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
    }

    /// Issue a self-signed certificate using the normal rcgen validity and SAN defaults.
    pub fn self_signed(&self, names: Vec<String>) -> Result<Certificate, rcgen::Error> {
        self.self_signed_with(CertificateParams::new(names)?)
    }

    /// Issue a self-signed certificate under the supplied profile with a serial
    /// and subject key identifier derived from this key.
    pub fn self_signed_with(
        &self,
        mut params: CertificateParams,
    ) -> Result<Certificate, rcgen::Error> {
        params.serial_number = Some(SerialNumber::from_slice(&self.serial_number()));
        params.key_identifier_method = KeyIdMethod::PreSpecified(
            subject_key_id(self.subject_public_key_info().as_slice()).to_vec(),
        );
        params.self_signed(self)
    }
}

impl PublicKeyData for P256Key {
    fn der_bytes(&self) -> &[u8] {
        self.public_point()
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for P256Key {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let signature: Signature = self
            .signing
            .try_sign_with_rng(&mut SysRng, message)
            .map_err(|_| rcgen::Error::RemoteKeyError)?;
        Ok(signature.to_der().as_bytes().to_vec())
    }
}

/// Derive the local subject key identifier from DER SubjectPublicKeyInfo.
pub fn subject_key_id(spki: &[u8]) -> [u8; 20] {
    truncated_sha256(spki)
}

fn truncated_sha256(input: &[u8]) -> [u8; 20] {
    let mut bytes = [0; 20];
    bytes.copy_from_slice(&Sha256::digest(input)[..20]);
    bytes
}
