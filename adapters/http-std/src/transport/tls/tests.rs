use super::*;
use gnunet_rustls_provider::certificate::{P256Key, into_tls_signing_key};
use rustls::{
    ServerConfig,
    sign::{CertifiedKey, SingleCertAndKey},
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;

type Test = Result<(), Box<dyn std::error::Error>>;

async fn handshake(policy: &Tls, endpoint: &Url, acceptor: &TlsAcceptor) -> Result<(), Error> {
    let (client, server) = tokio::io::duplex(16 * 1024);
    let acceptor = acceptor.clone();
    let peer = tokio::spawn(async move {
        let mut stream = acceptor.accept(server).await?;
        stream.write_u8(42).await?;
        stream.shutdown().await
    });
    let result: Result<(), Error> = async {
        let mut stream = policy.for_endpoint(Box::new(client), endpoint).await?;
        if stream.read_u8().await? != 42 {
            return Err(Fault::Malformed.into());
        }
        Ok(())
    }
    .await;
    let peer = peer.await.map_err(std::io::Error::other)?;
    result?;
    Ok(peer?)
}

#[test]
fn plaintext_and_https_endpoint_trust() -> Test {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    runtime
        .block_on(async { tokio::time::timeout(Duration::from_secs(3), endpoint_trust()).await? })
}

async fn endpoint_trust() -> Test {
    let proxy = Url::parse("https://proxy.example")?;
    let origin = Url::parse("https://origin.example")?;
    let public = Tls::mozilla();
    let (client, mut peer) = tokio::io::duplex(32);
    let mut plain = public
        .for_endpoint(Box::new(client), &Url::parse("http://origin.example")?)
        .await?;
    plain.write_all(b"GET").await?;
    let mut received = [0; 3];
    peer.read_exact(&mut received).await?;
    if &received != b"GET" {
        return Err("plain HTTP bytes were changed".into());
    }

    let key = P256Key::generate()?;
    let leaf = key.self_signed(vec!["proxy.example".into()])?.der().clone();
    let mut roots = RootCertStore::empty();
    roots.add(leaf.clone())?;
    let private = Tls::with_roots(roots)?;
    let certified = CertifiedKey::new(vec![leaf], into_tls_signing_key(key));
    let server = ServerConfig::builder_with_provider(gnunet_rustls_provider::provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    let acceptor = TlsAcceptor::from(Arc::new(server));
    handshake(&private, &proxy, &acceptor).await?;
    for (policy, endpoint) in [(&private, &origin), (&public, &proxy)] {
        let Err(Error::Io(error)) = handshake(policy, endpoint, &acceptor).await else {
            return Err("expected certificate verification to fail".into());
        };
        if !matches!(
            error.get_ref().and_then(|e| e.downcast_ref()),
            Some(rustls::Error::InvalidCertificate(_))
        ) {
            return Err(error.into());
        }
    }
    if !Arc::ptr_eq(&public.config()?, &Tls::mozilla().config()?)
        || Arc::ptr_eq(&private.config()?, &public.config()?)
    {
        return Err("default and explicit trust configuration ownership changed".into());
    }
    Ok(())
}
