//! Matching credentials installed under the caller's original directories.

use crate::{P256Key, certificate_pem};
use gnunet_native::{
    DirectorySync,
    filesystem::{
        BoundDirectory, EntryInfo, FileIdentity, FileSnapshot, WriterNamespace, private_parents,
        publication::{self, Destination, Published},
    },
};
use rcgen::{Certificate, CertificateParams, DistinguishedName, DnType, KeyUsagePurpose};
use std::{error::Error, ffi::OsStr, fmt, fs::File, io, path::Path};
use time::{Duration, OffsetDateTime};

const LOCK: &str = ".gnunet-transport-credentials.lock";
/// Maximum encoded private key size for transport credential files.
pub const TRANSPORT_KEY_BYTES: usize = 64 * 1024;
/// Maximum encoded certificate chain size for transport credential files.
pub const TRANSPORT_CERTIFICATE_BYTES: usize = 1024 * 1024;
type Cause = Box<dyn Error + Send + Sync>;

/// A newly published transport pair and its original in-memory TLS inputs.
#[derive(Debug)]
pub struct GeneratedTransportCredentials {
    /// The original signing key.
    pub key: P256Key,
    /// The matching self-signed leaf certificate.
    pub certificate: Certificate,
    /// Native directory synchronization observations, key first.
    pub directory_sync: [DirectorySync; 2],
}

/// Generate a fresh self-signed transport certificate and matching private key.
///
/// Missing parents are created privately. The selected regular files, including
/// a partial pair, may be replaced. Cooperating writers exclude one another
/// through one lock in each original directory. Readers and administrators must
/// wait for the operation to finish; replacement is atomic per file only.
///
/// # Errors
/// Refuses invalid or aliased destinations and reports operating system and
/// credential generation errors. After a partial replacement, rerun with the
/// same destinations to generate a matching pair before loading it.
pub fn create_transport_credentials(key: &Path, certificate: &Path) -> Result<(), Cause> {
    publish_pair(key, certificate, PublicationMode::RotateHttps).map(drop)
}

/// Publish fresh PEM credentials if either output is absent.
///
/// If a complete pair appears while acquiring the writer namespace, retain it
/// and return `None` so the caller can load it. An existing complete pair is
/// not validated as TLS material here.
///
/// # Errors
/// Returns native path, publication or credential generation failures. After
/// a partial replacement, regenerate both files before loading the pair.
pub fn recover_transport_credentials(
    key: &Path,
    certificate: &Path,
) -> Result<Option<GeneratedTransportCredentials>, Cause> {
    publish_pair(key, certificate, PublicationMode::RecoverHttps)
}

/// Initialize absent raw QUIC credentials as PKCS#8 and X.509 DER.
///
/// Return `None` if both files exist, leaving them for the caller to load.
///
/// # Errors
/// Returns native path, publication or generation failures. A partial
/// original pair is refused without replacing its existing credential.
pub fn initialize_quic_credentials(
    key: &Path,
    certificate: &Path,
) -> Result<Option<GeneratedTransportCredentials>, Cause> {
    publish_pair(key, certificate, PublicationMode::InitializeQuic)
}

#[derive(Clone, Copy)]
enum PublicationMode {
    RotateHttps,
    RecoverHttps,
    InitializeQuic,
}

fn publish_pair(
    key: &Path,
    certificate: &Path,
    mode: PublicationMode,
) -> Result<Option<GeneratedTransportCredentials>, Cause> {
    if key == certificate {
        return Err(invalid("key and certificate require distinct destinations").into());
    }

    let key = OutputPath::new(key)?;
    let cert = OutputPath::new(certificate)?;
    let (key_dir, key_id) = key.open_parent()?;
    let (cert_dir, cert_id) = cert.open_parent()?;
    let key_guard = key_dir.lock_writer(LOCK.into())?;
    let cert_guard = if key_id == cert_id {
        None
    } else {
        Some(cert_dir.lock_writer(LOCK.into())?)
    };
    let key = Slot::select(&key_guard, key, TRANSPORT_KEY_BYTES as u64)?;
    let cert = Slot::select(
        cert_guard.as_ref().unwrap_or(&key_guard),
        cert,
        TRANSPORT_CERTIFICATE_BYTES as u64,
    )?;
    if let (Some(key), Some(cert)) = (&key.prior, &cert.prior) {
        if key.initial().identity == cert.initial().identity {
            return Err(invalid("key and certificate select the same original file").into());
        }
        if !matches!(mode, PublicationMode::RotateHttps) {
            return Ok(None);
        }
    }
    if matches!(mode, PublicationMode::InitializeQuic)
        && (key.prior.is_some() || cert.prior.is_some())
    {
        return Err(
            invalid("partial configured TLS pair; existing credential left untouched").into(),
        );
    }

    let signing = P256Key::generate()?;
    let (certificate, directory_sync) = if matches!(mode, PublicationMode::InitializeQuic) {
        let certificate = signing.self_signed(vec![String::from("localhost")])?;
        let key_der = signing.pkcs8()?;
        let synced = install(&key, key_der.as_bytes(), &cert, certificate.der().as_ref())?;
        (certificate, synced)
    } else {
        let certificate = https_certificate(&signing)?;
        let cert_pem = certificate_pem(&certificate)?;
        let key_pem = signing.pkcs8_pem()?;
        let synced = install(&key, key_pem.as_bytes(), &cert, cert_pem.as_bytes())?;
        (certificate, synced)
    };
    Ok(Some(GeneratedTransportCredentials {
        key: signing,
        certificate,
        directory_sync,
    }))
}

fn https_certificate(signing: &P256Key) -> Result<Certificate, Cause> {
    let now = OffsetDateTime::now_utc();
    let mut profile = CertificateParams::new(vec![String::from("localhost")])?;
    profile.distinguished_name = DistinguishedName::new();
    profile
        .distinguished_name
        .push(DnType::CommonName, "GNUnet transport");
    profile.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    profile.not_before = now
        .checked_sub(Duration::minutes(5))
        .ok_or("transport certificate validity start overflow")?;
    profile.not_after = now
        .checked_add(Duration::days(365))
        .ok_or("transport certificate validity end overflow")?;
    Ok(signing.self_signed_with(profile)?)
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

struct OutputPath<'a> {
    path: &'a Path,
    name: &'a OsStr,
}

impl<'a> OutputPath<'a> {
    fn new(path: &'a Path) -> io::Result<Self> {
        let name = path
            .file_name()
            // Path::file_name also accepts directory syntax such as `key.pem/.`.
            .filter(|name| {
                path.as_os_str()
                    .as_encoded_bytes()
                    .ends_with(name.as_encoded_bytes())
            })
            .filter(|name| !name.eq_ignore_ascii_case(LOCK))
            .ok_or_else(|| invalid("credential path requires a non-reserved file name"))?;
        #[cfg(windows)]
        gnunet_native::paths::validate_win32_component(name)?;
        Ok(Self { path, name })
    }

    fn open_parent(&self) -> io::Result<(BoundDirectory, FileIdentity)> {
        private_parents(self.path)?;
        let parent = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = BoundDirectory::open(parent)?;
        let identity = FileIdentity::of(parent.directory().as_file())?;
        Ok((parent, identity))
    }

    // Publication uses exact NT child names. A normal consumer can resolve an
    // alternate spelling differently; its view grants no publication authority.
    #[cfg(windows)]
    fn verify_consumer_view(&self, expected: Option<FileIdentity>) -> io::Result<()> {
        use gnunet_native::paths::{exists, open_regular_file};

        let matches = match expected {
            Some(expected) => FileIdentity::of(&open_regular_file(self.path)?)? == expected,
            None => !exists(self.path)?,
        };
        if !matches {
            return Err(invalid(
                "ordinary Windows path selects another credential entry",
            ));
        }
        Ok(())
    }
}

struct Slot<'a> {
    parent: &'a WriterNamespace,
    output: OutputPath<'a>,
    prior: Option<FileSnapshot>,
}

impl<'a> Slot<'a> {
    fn select(parent: &'a WriterNamespace, output: OutputPath<'a>, limit: u64) -> io::Result<Self> {
        parent.verify()?;
        let directory = parent.directory();
        let name = output.name;
        let prior = match directory.entry_info(name) {
            Ok(EntryInfo::File(info)) => {
                let original = directory.open_file(name)?;
                let lock = directory.entry_info(OsStr::new(LOCK))?;
                if matches!(lock, EntryInfo::File(lock) if lock.identity == info.identity) {
                    return Err(invalid("credential path aliases the writer lock"));
                }
                Some(FileSnapshot::capture(
                    directory, name, original, info, limit,
                )?)
            }
            Ok(_) => return Err(invalid("credential destination is not a regular file")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        #[cfg(windows)]
        output.verify_consumer_view(prior.as_ref().map(|prior| prior.initial().identity))?;
        Ok(Self {
            parent,
            output,
            prior,
        })
    }

    fn verify(&self) -> io::Result<()> {
        self.parent.verify()?;
        let directory = self.parent.directory();
        if let Some(prior) = &self.prior {
            prior.verify(directory, self.output.name)?;
        } else {
            match directory.entry_info(self.output.name) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
                Ok(_) => {
                    return Err(io::Error::other(
                        "credential destination appeared before replacement",
                    ));
                }
            }
        }
        #[cfg(windows)]
        self.output
            .verify_consumer_view(self.prior.as_ref().map(|prior| prior.initial().identity))?;
        Ok(())
    }

    fn publish(
        &self,
        bytes: &[u8],
        related: impl FnOnce() -> io::Result<()>,
    ) -> Result<Published, publication::Failure> {
        let destination = if self.prior.is_some() {
            Destination::Replace
        } else {
            Destination::Create
        };
        publication::publish(
            self.parent.directory(),
            self.output.name,
            bytes,
            destination,
            || {
                self.verify()?;
                related()
            },
        )
    }

    fn verify_published(&self, original: &File) -> io::Result<()> {
        self.parent.verify()?;
        if !self
            .parent
            .directory()
            .same_file(self.output.name, original)?
        {
            return Err(io::Error::other("published credential changed"));
        }
        #[cfg(windows)]
        self.output
            .verify_consumer_view(Some(FileIdentity::of(original)?))?;
        Ok(())
    }

    fn retire(&self, original: &File) -> io::Result<()> {
        self.verify_published(original)?;
        let directory = self.parent.directory();
        directory.remove_file(self.output.name, original)?;
        directory.sync()?;
        Ok(())
    }
}

#[derive(Debug)]
struct PairFailure {
    key: publication::Failure,
    certificate: CertificateOutcome,
}

#[derive(Debug)]
enum CertificateOutcome {
    Failed(publication::Failure),
    Published,
    Retired,
    CleanupFailed(io::Error),
}

impl fmt::Display for PairFailure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "transport key: {}", self.key)?;
        match &self.certificate {
            CertificateOutcome::Failed(cause) => {
                write!(out, "; certificate: {cause}")?;
                if !cause.may_have_published {
                    return Ok(());
                }
            }
            CertificateOutcome::Published => write!(out, "; certificate was published")?,
            CertificateOutcome::Retired => {
                return write!(out, "; newly created certificate was removed");
            }
            CertificateOutcome::CleanupFailed(cause) => {
                write!(out, "; certificate cleanup failed: {cause}")?;
            }
        }
        write!(out, "; regenerate both files before use")
    }
}

impl Error for PairFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.certificate {
            CertificateOutcome::Failed(cause) => Some(cause),
            _ => Some(&self.key),
        }
    }
}

fn install(
    key: &Slot<'_>,
    secret: &[u8],
    cert: &Slot<'_>,
    pem: &[u8],
) -> Result<[DirectorySync; 2], Cause> {
    let mut certificate = None;
    // Seal the key before changing the certificate. Commit the key last so a
    // certificate write failure cannot replace a working private key.
    let (installed_key, key_sync) = match key.publish(secret, || {
        let result = cert.publish(pem, || key.verify());
        let failed = result.is_err();
        certificate = Some(result);
        if failed {
            return Err(io::Error::other("certificate publication failed"));
        }
        // Also catches initially absent names that alias on this filesystem.
        key.verify()
    }) {
        Ok(published) => published.into_parts(),
        Err(key_error) => {
            let outcome = match certificate {
                None => return Err(key_error.into()),
                Some(Err(error)) => CertificateOutcome::Failed(error),
                Some(Ok(published)) => {
                    let can_retire = cert.prior.is_none()
                        && (!key_error.may_have_published || key.verify().is_ok());
                    if can_retire {
                        match cert.retire(&published.into_parts().0) {
                            Ok(()) => CertificateOutcome::Retired,
                            Err(error) => CertificateOutcome::CleanupFailed(error),
                        }
                    } else {
                        CertificateOutcome::Published
                    }
                }
            };
            return Err(PairFailure {
                key: key_error,
                certificate: outcome,
            }
            .into());
        }
    };
    let (cert_file, cert_sync) = certificate
        .ok_or("key published without its certificate")??
        .into_parts();
    key.verify_published(&installed_key)
        .and_then(|()| cert.verify_published(&cert_file))
        .map_err(|error| {
            io::Error::other(format!(
                "could not confirm the published pair: {error}; regenerate both files before use"
            ))
        })?;
    Ok([key_sync, cert_sync])
}
