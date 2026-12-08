//! Bounded configured PEM/DER pair ownership.
//! HTTP/3 recovers a missing credential with the shared HTTPS PEM publisher.
//! Raw QUIC accepts an existing pair or creates a new pair when both are absent.
use super::{Failure, Pair};
use crate::{Profile, credentials::Tls};
use gnunet_certificate_host::{
    TRANSPORT_CERTIFICATE_BYTES, TRANSPORT_KEY_BYTES, initialize_quic_credentials,
    recover_transport_credentials,
};
use gnunet_native::{
    DirectorySync,
    filesystem::{Directory, validate_private_file},
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{
    fs,
    io::{self, Read},
    path::Path,
    sync::Arc,
};
use zeroize::Zeroizing;
const CHAIN: usize = 16;
#[cfg(test)]
mod tests;
fn invalid(text: &'static str) -> Failure {
    io::Error::new(io::ErrorKind::InvalidData, text).into()
}
fn present(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(true),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "credential path is not a regular file",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
struct CredentialFile {
    _directory: Directory,
    file: fs::File,
    observed: usize,
    // One byte past the credential limit detects growth after opening.
    maximum: usize,
}

impl CredentialFile {
    fn open(path: &Path, limit: usize) -> Result<Self, Failure> {
        let directory = Directory::open(parent(path))?;
        let name = path
            .file_name()
            .ok_or_else(|| invalid("credential path requires a file name"))?;
        let file = directory.open_file(name)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > u64::try_from(limit)? {
            return Err(invalid("credential exceeds its regular-file byte bound"));
        }
        Ok(Self {
            _directory: directory,
            file,
            observed: usize::try_from(metadata.len())?,
            maximum: limit.checked_add(1).ok_or("credential size overflow")?,
        })
    }

    fn read(mut self) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let mut target = self.observed + 1;
        let mut body = Zeroizing::new(Vec::new());
        let mut used = 0;
        while used < self.maximum {
            if used == body.len() {
                // A file can grow after metadata is read. Allocate separately
                // so the previous bytes are wiped before their allocation is
                // freed, including for PEM files that contain both credentials.
                let mut next = Zeroizing::new(Vec::new());
                next.try_reserve_exact(target)?;
                next.extend_from_slice(&body);
                next.resize(target, 0);
                body = next;
                target = target.saturating_mul(2).min(self.maximum);
            }
            match self.file.read(&mut body[used..]) {
                Ok(0) => break,
                Ok(read) => used += read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        if used == 0 || used == self.maximum {
            return Err(invalid("credential is empty or exceeds byte bound"));
        }
        body.truncate(used);
        Ok(body)
    }
}

fn read_key(path: &Path) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let input = CredentialFile::open(path, TRANSPORT_KEY_BYTES)?;
    validate_private_file(&input.file)?;
    input.read()
}

fn pem(bytes: &[u8]) -> bool {
    bytes
        .windows(b"-----BEGIN ".len())
        .any(|v| v == b"-----BEGIN ")
}
fn install(
    profile: Profile,
    certificates: Vec<CertificateDer<'static>>,
    key: Zeroizing<PrivateKeyDer<'static>>,
) -> Result<Tls, Failure> {
    let provider = gnunet_rustls_provider::provider();
    let client = crate::tls::client(Arc::clone(&provider))?;
    // Rustls consumes the original owned installation input and performs actual
    // key/certificate consistency checking. The retained parser copy is zeroized.
    let server = crate::tls::server(provider, certificates, key.clone_key())?;
    Ok(Tls::from_configs(client, server, profile)?)
}
fn load_key(path: &Path) -> Result<Zeroizing<PrivateKeyDer<'static>>, Failure> {
    let key_body = read_key(path)?;
    let key = if pem(&key_body) {
        PrivateKeyDer::from_pem_slice(&key_body)
            .map_err(|_| invalid("invalid PEM private TLS key"))?
    } else {
        // Parse by borrowing first, so invalid DER is never moved into an ordinary
        // unzeroized Vec on the library's error path.
        PrivateKeyDer::try_from(&key_body[..])
            .map_err(|_| invalid("invalid DER private TLS key"))?
            .clone_key()
    };
    Ok(Zeroizing::new(key))
}

fn load(profile: Profile, pair: &Pair) -> Result<Tls, Failure> {
    let key = load_key(&pair.key)?;
    let mut certificate_body =
        CredentialFile::open(&pair.certificate, TRANSPORT_CERTIFICATE_BYTES)?.read()?;
    let mut certificates = Vec::new();
    certificates.try_reserve_exact(CHAIN)?;
    if pem(&certificate_body) {
        for c in CertificateDer::pem_slice_iter(&certificate_body) {
            if certificates.len() == CHAIN {
                return Err(invalid("certificate chain exceeds entry bound"));
            }
            certificates.push(c.map_err(|_| invalid("invalid PEM TLS certificate"))?);
        }
    } else {
        // Transfer the DER body directly to the TLS provider.
        certificates.push(CertificateDer::from(std::mem::take(&mut *certificate_body)));
    }
    if certificates.is_empty() {
        return Err(invalid("empty certificate chain"));
    }
    install(profile, certificates, key)
}
fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
pub(crate) struct Prepared {
    pub tls: Tls,
    pub directory_sync: [Option<DirectorySync>; 2],
}
fn load_prepared(profile: Profile, pair: &Pair) -> Result<Prepared, Failure> {
    Ok(Prepared {
        tls: load(profile, pair)?,
        directory_sync: [None, None],
    })
}

pub(super) fn prepare(profile: Profile, pair: Option<&Pair>) -> Result<Prepared, Failure> {
    let Some(pair) = pair else {
        return Ok(Prepared {
            tls: Tls::fresh(profile, vec!["localhost".to_string()])?,
            directory_sync: [None, None],
        });
    };
    if (present(&pair.key)?, present(&pair.certificate)?) == (true, true) {
        return load_prepared(profile, pair);
    }
    let generated = match profile {
        Profile::Raw => initialize_quic_credentials(&pair.key, &pair.certificate),
        Profile::Http3 => recover_transport_credentials(&pair.key, &pair.certificate),
    }
    .map_err(|cause| -> Failure { cause })?;
    let Some(material) = generated else {
        return load_prepared(profile, pair);
    };
    Ok(Prepared {
        tls: Tls::from_generated(profile, material.certificate.der().clone(), material.key)?,
        directory_sync: material.directory_sync.map(Some),
    })
}
