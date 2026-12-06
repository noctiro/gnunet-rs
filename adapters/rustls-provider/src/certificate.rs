//! Bind locally generated certificate keys to the TLS provider.
pub use crate::sign::into_tls_signing_key;
pub use gnunet_certificate_host::P256Key;

#[cfg(feature = "ca-issuance")]
mod issuer;
#[cfg(feature = "ca-issuance")]
pub use issuer::{IssuanceError, ServerIssuer};

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::sign::CertifiedKey;

    #[test]
    fn signing_key_transfer_preserves_the_certificate_identity()
    -> Result<(), Box<dyn std::error::Error>> {
        let key = P256Key::generate()?;
        let certificate = key.self_signed(vec!["peer.example".into()])?.der().clone();
        let mismatched = CertifiedKey::new(
            vec![certificate.clone()],
            into_tls_signing_key(P256Key::generate()?),
        );
        if mismatched.keys_match().is_ok() {
            return Err("unrelated certificate key was accepted".into());
        }
        CertifiedKey::new(vec![certificate], into_tls_signing_key(key)).keys_match()?;
        Ok(())
    }
}
