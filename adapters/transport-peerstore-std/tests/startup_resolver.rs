//! The foreground owns and drives the real process Resolver while identity waits.
use gnunet_config::Configuration;
use gnunet_service_runtime::Activation;
use gnunet_service_runtime::local::Listener as UnixListener;
use gnunet_transport_peerstore_runtime::{
    Limits,
    startup::{self, ServiceStartup},
};
use std::{error::Error, io, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::oneshot,
};

#[tokio::test(flavor = "current_thread")]
async fn pending_identity_does_not_repoll_completed_original_resolver_future()
-> Result<(), Box<dyn Error>> {
    let directory = gnunet_test_fixtures::private_directory()?;
    let root = directory.path();
    let resolver_path = root.join("resolver");
    let listener = UnixListener::bind(&resolver_path)?;
    let mut cfg = Configuration::default();
    for (section, path) in [
        (b"resolver".as_slice(), resolver_path),
        (b"transport", root.join("transport")),
        (b"peerstore", root.join("peerstore")),
    ] {
        cfg.set_value(
            section,
            b"UNIXPATH",
            Some(&gnunet_native::os_bytes::encode(path.as_os_str())),
        )?;
    }
    cfg.set_value(
        b"pils",
        b"HOSTNAME",
        Some(b"original-identity-lookup.invalid"),
    )?;
    cfg.set_value(b"pils", b"PORT", Some(b"1"))?;
    let (retired, resolver_retired) = oneshot::channel();
    let resolver = async {
        let (mut stream, _) = listener.accept().await?;
        let mut header = [0; 4];
        stream.read_exact(&mut header).await?;
        let size = usize::from(u16::from_be_bytes([header[0], header[1]]));
        assert!((17..=65535).contains(&size));
        let mut request = vec![0; size];
        request[..4].copy_from_slice(&header);
        stream.read_exact(&mut request[4..]).await?;
        assert_eq!(&header[2..], &4_u16.to_be_bytes());
        assert_eq!(&request[16..], b"original-identity-lookup.invalid\0");
        // Official RESOLVER_RESPONSE(5): unchanged opaque four-byte ID and no
        // payload is the genuine END; it is not an address or a PILS reply.
        let mut end = [0_u8; 8];
        end[..2].copy_from_slice(&8_u16.to_be_bytes());
        end[2..4].copy_from_slice(&5_u16.to_be_bytes());
        end[4..].copy_from_slice(&request[12..16]);
        stream.write_all(&end).await?;
        assert_eq!(stream.read(&mut [0]).await?, 0);
        retired
            .send(())
            .map_err(|()| "foreground stopped before Resolver retired")?;
        Ok::<_, Box<dyn Error>>(())
    };
    let service = startup::foreground_service(
        ServiceStartup {
            config: &cfg,
            activation: Activation::default(),
            state_directory: root.join("state"),
            included_hellos: None,
            limits: startup::ConfiguredLimits::read(&cfg, Limits::default())?,
        },
        async |_, _, _| {
            Err(io::Error::other(
                "foreground became ready without a PILS identity",
            ))
        },
        async {
            resolver_retired.await.map_err(io::Error::other)?;
            // Give the foreground another poll while the Resolver is idle.
            tokio::task::yield_now().await;
            Ok(())
        },
        |_| {},
        |_| {},
    );
    let (report, ()) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::try_join!(service, resolver)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "transport Resolver did not retire"))??;
    assert_eq!(report.activations, 0);
    Ok(())
}
