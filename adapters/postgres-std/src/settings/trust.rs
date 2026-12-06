//! Own the selected trust roots through the PostgreSQL startup deadline.

use super::Error;
use gnunet_native::filesystem::open_regular;
use rustls::{ClientConfig, RootCertStore, pki_types::CertificateDer, pki_types::pem::PemObject};
use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio_postgres::config::SslNegotiation;
use tokio_postgres_rustls::MakeRustlsConnect;

const MAX_ROOT_BYTES: u64 = 1024 * 1024;

#[derive(Clone)]
pub(super) enum Trust {
    Mozilla,
    UserDefault,
    File(Arc<Path>),
}

impl Trust {
    pub(super) fn file(path: &Path) -> Result<Self, Error> {
        let absolute = std::path::absolute(path).map_err(|_| Error::TrustRoots)?;
        Ok(Self::File(absolute.into()))
    }

    pub(super) async fn connector(
        &self,
        negotiation: SslNegotiation,
    ) -> Result<MakeRustlsConnect, Error> {
        let roots = if matches!(self, Self::Mozilla) {
            mozilla_roots()
        } else {
            let trust = self.clone();
            tokio::task::spawn_blocking(move || trust.load())
                .await
                .map_err(|_| Error::TrustRoots)??
        };
        let mut config = ClientConfig::builder_with_provider(gnunet_rustls_provider::provider())
            .with_safe_default_protocol_versions()
            .map_err(Error::Tls)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        if negotiation == SslNegotiation::Direct {
            config.alpn_protocols = vec![b"postgresql".to_vec()];
        }
        Ok(MakeRustlsConnect::new(config))
    }

    fn load(&self) -> Result<RootCertStore, Error> {
        match self {
            Self::Mozilla => Ok(mozilla_roots()),
            Self::UserDefault => load_file(&user_root_file()?),
            Self::File(path) => load_file(path),
        }
    }
}

fn mozilla_roots() -> RootCertStore {
    webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect()
}

fn user_root_file() -> Result<PathBuf, Error> {
    #[cfg(unix)]
    let (base, directory) = (
        gnunet_native::accounts::effective_home_directory().map_err(|_| Error::TrustRoots)?,
        ".postgresql",
    );
    #[cfg(windows)]
    let (base, directory) = (std::env::var_os("APPDATA").map(PathBuf::from), "postgresql");
    base.filter(|path| path.is_absolute())
        .map(|path| path.join(directory).join("root.crt"))
        .ok_or(Error::TrustRoots)
}

fn load_file(path: &Path) -> Result<RootCertStore, Error> {
    let file = open_regular(path)
        .map_err(|_| Error::TrustRoots)?
        .ok_or(Error::TrustRoots)?;
    let mut bytes = Vec::new();
    let _count = file
        .take(MAX_ROOT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::TrustRoots)?;
    if bytes.len() as u64 > MAX_ROOT_BYTES {
        return Err(Error::TrustRoots);
    }
    let mut roots = RootCertStore::empty();
    for item in CertificateDer::pem_slice_iter(&bytes) {
        roots
            .add(item.map_err(|_| Error::TrustRoots)?)
            .map_err(|_| Error::TrustRoots)?;
    }
    if roots.is_empty() {
        return Err(Error::TrustRoots);
    }
    Ok(roots)
}
