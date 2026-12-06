//! Hold a real PILS result across withdrawal of its original address owner.

use super::{
    Directory, Failure, PilsFixture, activated, communicator_eof, hello, own_rows, pils,
    published_own_rows, runtime_only, source, step,
};
use gnunet_eddsa::EddsaPublicKey;
use gnunet_pils::client::{Inbound, OperationKind};
use gnunet_pils_host::{client, service};
use gnunet_service_runtime::{
    clock::{RuntimeClock, SystemClock},
    local::{Listener as UnixListener, Stream as UnixStream},
    service::Listener,
};
use gnunet_transport::own_wire::AddressRecord;
use gnunet_transport_peerstore_runtime::peerstore::Journal;
use gnunet_transport_peerstore_runtime::{Instances, Progress, Runtime, ServicePorts};
use gnunet_wire::official::{
    communicator::{Characteristics, IpNetwork, Request},
    message_type::PILS_SIGN_REQUEST,
};
use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{io::AsyncWriteExt, time::Instant};

async fn advertise(endpoint: &Path, address: SocketAddr) -> Result<UnixStream, Failure> {
    let native = format!("tcp-{address}");
    let mut transport = UnixStream::connect(endpoint).await?;
    for request in [
        Request::Register {
            characteristics: Characteristics::Reliable,
            can_burst: false,
            prefix: b"tcp",
        },
        Request::AddAddress {
            id: 0,
            validity: u64::MAX,
            network: if address.ip().is_loopback() {
                IpNetwork::Loopback.value()
            } else {
                IpNetwork::Lan.value()
            },
            address: native.as_bytes(),
        },
    ] {
        let mut frame = vec![0; request.encoded_len()?];
        request.encode(&mut frame)?;
        transport.write_all(&frame).await?;
    }
    Ok(transport)
}

async fn queue_signature_reply(pils: &mut PilsFixture) -> Result<(), Failure> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let listeners = [Listener::Unix(&pils.listener)];
    let mut observe = |_| {};
    loop {
        match pils
            .host
            .drive(&listeners, &mut observe, Some(deadline))
            .await?
        {
            service::Progress::Request {
                message: PILS_SIGN_REQUEST,
                handled: service::Handled::Reply { crypto_error: None },
                ..
            } => return Ok(()),
            service::Progress::Request { .. }
            | service::Progress::WaitDeadline
            | service::Progress::Closed => {
                return Err("expected the original address SIGN reply".into());
            }
            _ => {}
        }
    }
}

async fn withdrawal_while_signed_reply_waits(address: SocketAddr) -> Result<(), Failure> {
    let directory = Directory::new()?;
    let pils_path = directory.0.join("pils");
    let mut signer = pils(&pils_path, 17).await?;
    let transport_path = directory.0.join("tr");
    let tr = UnixListener::bind(&transport_path)?;
    let ps = UnixListener::bind(directory.0.join("ps"))?;
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let mut instances = Instances::new();
    let mut runtime = Runtime::new_service(
        &mut instances,
        ServicePorts {
            pils: source(&pils_path, clock.clone())?,
            clock,
            journal: Journal::open(directory.0.join("journal"))?,
        },
        Default::default(),
        Default::default(),
    )?;
    let peer = activated(&mut runtime, &mut signer, &tr, &ps).await?;
    let mut original = advertise(&transport_path, address).await?;

    // There are no remote queues or committed addresses, so the only SIGN
    // available is the admitted local-address certificate.
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        let progress = runtime_only(&mut runtime, &tr, &ps).await?;
        if let Some(Progress::Pils(client::Progress::Written(written))) = progress {
            assert_eq!(written.kind, OperationKind::Sign);
            assert!(!written.canceled);
            break;
        }
        assert!(
            Instant::now() < end,
            "{address}: local address SIGN did not reach PILS"
        );
    }
    queue_signature_reply(&mut signer).await?;

    // Stop polling PILS until the service has closed the original owner and
    // removed its leases. The real signature is queued but has not been sent.
    original.shutdown().await?;
    let end = Instant::now() + Duration::from_secs(3);
    while !communicator_eof(&original)? {
        let _progress = runtime_only(&mut runtime, &tr, &ps).await?;
        assert!(
            Instant::now() < end,
            "{address}: original communicator did not retire"
        );
    }
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        match step(&mut runtime, &mut signer, &tr, &ps).await? {
            Some(Progress::Pils(client::Progress::Inbound(Inbound::Ignored))) => break,
            Some(Progress::Pils(client::Progress::Inbound(Inbound::Complete(_)))) => {
                return Err(format!("{address}: retired address kept signature authority").into());
            }
            _ => {}
        }
        assert!(
            Instant::now() < end,
            "{address}: no retirement for the original SIGN reply"
        );
    }
    let rows = own_rows(&mut runtime, &mut signer, &tr, &ps, peer).await?;
    assert!(rows.addresses.is_empty() && rows.hellos.is_empty());
    assert_eq!(runtime.identity(), Some(peer));
    assert_eq!(runtime.report().pils_losses, 0);

    // A fresh communicator can reuse the numeric ID, but only its own address
    // may be committed under the unchanged PILS peer and connection.
    let mut replacement = address;
    replacement.set_port(2087);
    let native = format!("tcp-{replacement}");
    let communicator = advertise(&transport_path, replacement).await?;
    let rows = published_own_rows(&mut runtime, &mut signer, &tr, &ps, peer, 1).await?;
    let record = AddressRecord::parse(&rows.addresses[0])?;
    record.verify(EddsaPublicKey::from_bytes(peer))?;
    assert_eq!(record.native, native.as_bytes());
    let mut scratch = [0; 4096];
    let aggregate =
        gnunet_hello::Hello::parse_message(&rows.hellos[0], None, &mut scratch, hello())?;
    aggregate.verify_at(
        gnunet_hello::SignatureProfile::Gnunet029,
        SystemClock.sample()?.now,
    )?;
    assert_eq!(aggregate.peer().as_bytes(), &peer);
    let expected_url = format!("tcp://{replacement}");
    assert!(
        aggregate
            .addresses()
            .map(|value| value.as_bytes())
            .eq([expected_url.as_bytes()])
    );
    assert_eq!(runtime.report().activations, 1);
    assert_eq!(runtime.report().pils_losses, 0);
    drop(communicator);
    let _rows = published_own_rows(&mut runtime, &mut signer, &tr, &ps, peer, 0).await?;
    runtime.close()?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn withdrawn_address_cannot_publish_a_late_native_pils_signature() -> Result<(), Failure> {
    for address in ["127.0.0.1:2086", "[fe80::1%7]:2086"] {
        withdrawal_while_signed_reply_waits(address.parse()?).await?;
    }
    Ok(())
}
