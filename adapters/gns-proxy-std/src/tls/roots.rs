//! Owns the PKIX trust store and its one-to-one mapping to original certificate DER.

use std::borrow::Cow;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use gnunet_dns::tlsa::{Association, Selector};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, TrustAnchor};
use zeroize::Zeroizing;

use super::{Guard, MAX_CERT_BYTES, TlsError, ca_validity, guarded, matches_bytes, wall_now};

const MAX_PUBLIC_ROOT_PEM_BYTES: usize = 8 * 1024 * 1024;
const MAX_PUBLIC_ROOT_CERTIFICATES: usize = 512;
const MAX_MOZILLA_ROOTS: usize = 1024;

/// Public root-file limits. Configured values must also fit the hard caps of
/// 8 MiB PEM, 512 certificates and 128 KiB for each decoded DER certificate.
#[derive(Clone, Copy, Debug)]
pub struct TrustRootLimits {
    /// Maximum input PEM bytes, bounded above by the module's 8 MiB hard limit.
    pub max_pem_bytes: usize,
    /// Maximum explicit root certificates, bounded above by the hard limit of 512.
    pub max_certificates: usize,
}

impl Default for TrustRootLimits {
    fn default() -> Self {
        Self {
            max_pem_bytes: 4 * 1024 * 1024,
            max_certificates: 256,
        }
    }
}

/// Mozilla's trust policy and the original DER of every configured anchor.
pub struct TrustRoots {
    store: Arc<RootCertStore>,
    certificates: Vec<CertificateDer<'static>>,
}

impl fmt::Debug for TrustRoots {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustRoots")
            .field("anchors", &self.store.len())
            .finish()
    }
}

impl TrustRoots {
    /// Use Mozilla's bundled trust policy and root certificates.
    pub fn mozilla(guard: &Guard) -> Result<Arc<Self>, TlsError> {
        let (store, certificates) = mozilla_bundle(guard)?;
        Ok(Self::new(store, certificates))
    }

    /// Load once under the host's startup guard, then share the returned Arc.
    /// The explicit file must consist solely of CERTIFICATE PEM sections and
    /// ASCII whitespace. Private keys, unknown sections, preambles, nested or
    /// unmatched sections and duplicate DER certificates are rejected. Supplied
    /// roots must be currently valid CAs permitted to sign TLS server chains;
    /// no private-key parser or signing operation is used by this method.
    pub fn from_pem(
        public_roots_pem: &Path,
        limits: TrustRootLimits,
        guard: &Guard,
    ) -> Result<Arc<Self>, TlsError> {
        guard()?;
        if public_roots_pem.as_os_str().as_encoded_bytes().len() > 4096 {
            return Err(TlsError::Limit("public root PEM path"));
        }
        if limits.max_pem_bytes == 0
            || limits.max_pem_bytes > MAX_PUBLIC_ROOT_PEM_BYTES
            || limits.max_certificates == 0
            || limits.max_certificates > MAX_PUBLIC_ROOT_CERTIFICATES
        {
            return Err(TlsError::Configuration("invalid public root PEM limits"));
        }
        let mut file = guarded(guard, || {
            File::open(public_roots_pem).map_err(|error| TlsError::Io(Arc::new(error)))
        })?;
        let metadata = guarded(guard, || {
            file.metadata()
                .map_err(|error| TlsError::Io(Arc::new(error)))
        })?;
        if !metadata.is_file() || metadata.len() > limits.max_pem_bytes as u64 {
            return Err(TlsError::Limit(
                "public root PEM must be a bounded regular file",
            ));
        }
        // Also erase the input if a misconfigured file unexpectedly contains a key.
        let mut pem = Zeroizing::new(Vec::new());
        let mut chunk = Zeroizing::new([0_u8; 8192]);
        loop {
            let count = guarded(guard, || {
                file.read(&mut chunk[..])
                    .map_err(|error| TlsError::Io(Arc::new(error)))
            })?;
            if count == 0 {
                break;
            }
            if pem
                .len()
                .checked_add(count)
                .ok_or(TlsError::Limit("public root PEM bytes"))?
                > limits.max_pem_bytes
            {
                return Err(TlsError::Limit("public root PEM bytes"));
            }
            pem.extend_from_slice(&chunk[..count]);
        }
        // PemObject's standard decoder intentionally ignores unrelated section
        // labels. First constrain framing so keys/unknown blocks cannot be ignored.
        let expected_count = guarded(guard, || {
            certificate_only_pem(&pem, limits.max_certificates)
        })?;
        let (mut store, mut certificates) = mozilla_bundle(guard)?;
        let now = wall_now(guard)?;
        let mut configured = Vec::with_capacity(expected_count);
        let mut sections = CertificateDer::pem_slice_iter(&pem);
        while let Some(section) = guarded(guard, || Ok(sections.next()))? {
            let certificate =
                section.map_err(|_| TlsError::Certificate("public root PEM encoding"))?;
            if certificate.is_empty() || certificate.len() > MAX_CERT_BYTES {
                return Err(TlsError::Limit("public root DER bytes"));
            }
            if configured.len() >= expected_count {
                return Err(TlsError::Certificate(
                    "public root PEM section count mismatch",
                ));
            }
            if configured.contains(&certificate) {
                return Err(TlsError::InvalidInput("duplicate public root certificate"));
            }
            ca_validity(certificate.as_ref(), now, guard)?;
            configured.push(certificate);
        }
        if configured.len() != expected_count {
            return Err(TlsError::Certificate(
                "public root PEM section count mismatch",
            ));
        }
        // Keep Mozilla's constraints when the same certificate is also in the PEM.
        for certificate in configured {
            guard()?;
            if certificates.contains(&certificate) {
                continue;
            }
            let anchor = guarded(guard, || {
                webpki::anchor_from_trusted_cert(&certificate)
                    .map(|anchor| anchor.to_owned())
                    .map_err(|_| TlsError::Certificate("public root anchor"))
            })?;
            store.roots.push(anchor);
            certificates.push(certificate);
        }
        guard()?;
        Ok(Self::new(store, certificates))
    }

    fn new(store: RootCertStore, certificates: Vec<CertificateDer<'static>>) -> Arc<Self> {
        Arc::new(Self {
            store: Arc::new(store),
            certificates,
        })
    }

    pub(super) fn store(&self) -> &Arc<RootCertStore> {
        &self.store
    }

    /// Check the certificate belonging to the actual selected anchor. Compact
    /// anchors can compare equal even when their original certificates differ.
    pub(super) fn matches_anchor(
        &self,
        association: Association<'_>,
        anchor: &TrustAnchor<'_>,
        guard: &Guard,
    ) -> Result<bool, TlsError> {
        let index = self
            .store
            .roots
            .element_offset(anchor)
            .ok_or(TlsError::Configuration("unrecognized PKIX path anchor"))?;
        match association.selector() {
            Selector::Certificate => {
                matches_bytes(association, self.certificates[index].as_ref(), guard)
            }
            Selector::SubjectPublicKeyInfo => guarded(guard, || {
                Ok(association.matches_selected(webpki::spki_for_anchor(anchor).as_ref()))
            }),
        }
    }

    /// Let PKIX-TA continue past a locally trusted intermediate to a higher
    /// authority. These additional candidates still undergo full path checks.
    pub(super) fn path_candidates<'a>(
        &'a self,
        peer: &'a [CertificateDer<'a>],
    ) -> Cow<'a, [CertificateDer<'a>]> {
        let explicit = &self.certificates[webpki_roots::TLS_SERVER_ROOTS.len()..];
        if explicit
            .iter()
            .all(|certificate| peer.contains(certificate))
        {
            return Cow::Borrowed(peer);
        }
        Cow::Owned(
            peer.iter()
                .chain(
                    explicit
                        .iter()
                        .filter(|certificate| !peer.contains(certificate)),
                )
                .map(|certificate| CertificateDer::from(certificate.as_ref()))
                .collect(),
        )
    }
}

fn mozilla_bundle(
    guard: &Guard,
) -> Result<(RootCertStore, Vec<CertificateDer<'static>>), TlsError> {
    let anchors = webpki_roots::TLS_SERVER_ROOTS;
    let certificates = webpki_root_certs::TLS_SERVER_ROOT_CERTS;
    if anchors.len() > MAX_MOZILLA_ROOTS {
        return Err(TlsError::Limit("Mozilla PKIX root count"));
    }
    if anchors.len() != certificates.len() {
        return Err(TlsError::Configuration("Mozilla PKIX root bundle count"));
    }
    for (anchor, certificate) in anchors.iter().zip(certificates) {
        guarded(guard, || {
            let parsed = webpki::anchor_from_trusted_cert(certificate)
                .map_err(|_| TlsError::Configuration("Mozilla root DER"))?;
            if parsed.subject != anchor.subject
                || parsed.subject_public_key_info != anchor.subject_public_key_info
            {
                return Err(TlsError::Configuration("Mozilla PKIX root bundle order"));
            }
            Ok(())
        })?;
    }
    Ok((
        RootCertStore {
            roots: anchors.to_vec(),
        },
        certificates.to_vec(),
    ))
}

/// Strict framing only; base64/DER decoding is performed by rustls' PemObject.
fn certificate_only_pem(pem: &[u8], max_certificates: usize) -> Result<usize, TlsError> {
    if !pem.is_ascii() {
        return Err(TlsError::InvalidInput("public root PEM must be ASCII"));
    }
    let text =
        std::str::from_utf8(pem).map_err(|_| TlsError::InvalidInput("public root PEM encoding"))?;
    let mut inside = false;
    let mut certificates = 0_usize;
    for line in text.lines() {
        let line = line.trim_matches(|character: char| character.is_ascii_whitespace());
        if !inside {
            if line.is_empty() {
                continue;
            }
            if line != "-----BEGIN CERTIFICATE-----" {
                return Err(TlsError::InvalidInput(
                    "only public CERTIFICATE PEM sections are accepted",
                ));
            }
            inside = true;
        } else if line == "-----END CERTIFICATE-----" {
            inside = false;
            certificates = certificates
                .checked_add(1)
                .ok_or(TlsError::Limit("public root certificate count"))?;
            if certificates > max_certificates {
                return Err(TlsError::Limit("public root certificate count"));
            }
        } else if !line
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
        {
            return Err(TlsError::InvalidInput(
                "invalid or ambiguous public root PEM section",
            ));
        }
    }
    if inside || certificates == 0 {
        return Err(TlsError::InvalidInput(
            "missing or unterminated public root certificate",
        ));
    }
    Ok(certificates)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mozilla_keeps_original_certificate_and_out_of_band_constraints()
    -> Result<(), Box<dyn std::error::Error>> {
        // Mozilla applies the .tr restriction outside this certificate's DER.
        const ROOT_NAME: &[u8] = b"TUBITAK Kamu SM SSL Kok Sertifikasi - Surum 1";
        const ROOT_SHA256: &[u8; 32] =
            b"\x46\xed\xc3\x68\x90\x46\xd5\x3a\x45\x3f\xb3\x10\x4a\xb8\x0d\xca\
            \xec\x65\x8b\x26\x60\xea\x16\x29\xdd\x7e\x86\x79\x90\x64\x87\x16";
        let guard: Guard = Arc::new(|| Ok(()));
        let roots = TrustRoots::mozilla(&guard)?;
        let anchor = roots
            .store()
            .roots
            .iter()
            .find(|anchor| anchor.subject.as_ref().ends_with(ROOT_NAME))
            .ok_or("Mozilla bundle is missing the constrained TUBITAK root")?;

        assert_eq!(
            anchor.name_constraints.as_deref(),
            Some(b"\xa0\x070\x05\x82\x03.tr".as_slice())
        );
        let association = Association::from_fields(0, 0, 1, ROOT_SHA256)?;
        assert!(roots.matches_anchor(association, anchor, &guard)?);
        Ok(())
    }
}
