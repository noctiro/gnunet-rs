//! Verified TLS for the selected origin or proxy endpoint.
use super::{Error, Fault, Socket, hostname};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::{
    fmt,
    sync::{Arc, LazyLock},
};
use url::Url;

/// HTTPS trust policy. Certificate validity uses the system clock.
#[derive(Clone)]
pub struct Tls(Trust);

#[derive(Clone)]
enum Trust {
    Mozilla,
    Custom(Arc<ClientConfig>),
}

impl fmt::Debug for Tls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tls(verified, X509-system-wall-clock, redacted)")
    }
}

impl Tls {
    /// Select the bundled Mozilla roots. The first HTTPS connection builds
    /// the shared configuration; plain HTTP needs no trust store.
    #[must_use]
    pub const fn mozilla() -> Self {
        Self(Trust::Mozilla)
    }

    /// Configure this policy with the caller's roots instead of the Mozilla store.
    pub fn with_roots(roots: RootCertStore) -> Result<Self, Error> {
        Ok(Self(Trust::Custom(build_config(roots)?)))
    }

    fn config(&self) -> Result<Arc<ClientConfig>, rustls::Error> {
        static MOZILLA: LazyLock<Result<Arc<ClientConfig>, rustls::Error>> = LazyLock::new(|| {
            build_config(webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect())
        });
        match &self.0 {
            Trust::Mozilla => (*MOZILLA).clone(),
            Trust::Custom(config) => Ok(Arc::clone(config)),
        }
    }

    pub(super) async fn for_endpoint(
        &self,
        socket: Socket,
        endpoint: &Url,
    ) -> Result<Socket, Error> {
        if endpoint.scheme() != "https" {
            return Ok(socket);
        }
        let name = ServerName::try_from(hostname(endpoint)?.into_owned())
            .map_err(|_| Fault::InvalidInput)?;
        let tls = tokio_rustls::TlsConnector::from(self.config()?)
            .connect(name, socket)
            .await?;
        Ok(Box::new(tls))
    }
}

fn build_config(roots: RootCertStore) -> Result<Arc<ClientConfig>, rustls::Error> {
    let mut config = ClientConfig::builder_with_provider(gnunet_rustls_provider::provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.enable_early_data = false;
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests;
