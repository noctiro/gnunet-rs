use super::*;
use gnunet_client_host::EndpointSource;
use gnunet_service_runtime::clock::{RuntimeClock, SystemClock};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
};

#[test]
fn backpressure_keeps_the_request_until_its_storage_moves_to_the_query()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { tokio::time::timeout(Duration::from_secs(5), exercise()).await })??;
    Ok(())
}

async fn exercise() -> Result<(), Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut peer = TcpStream::connect(listener.local_addr()?).await?;
    let (connection, _) = listener.accept().await?;
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let sources = Sources::new(
        EndpointSource::unix_with_clock("gns-unused".into(), clock.clone()),
        EndpointSource::unix_with_clock("namestore-unused".into(), clock.clone()),
    )?;
    let limits = Limits {
        queries: 1,
        queries_per_client: 1,
        ..Limits::default()
    };
    let registry = Rc::new(Registry::new(limits, 0)?);
    let mut session = Session::new(
        Connection::from_tcp(connection),
        sources,
        limits,
        registry.clone(),
        Rc::new(Control::new()),
        false,
        Targets::new(clock.as_ref(), limits.first_input)?,
    )?;
    let mut key = [0; ipc::KEY_BYTES];
    key[..4].copy_from_slice(&ipc::EDKEY.to_be_bytes());
    let request = ipc::Request::Collect {
        id: 23,
        subject: ipc::PrivateKey::new(&key)?,
        issuer: ipc::Key::new(&key)?,
        attribute: b"owner",
        resolution: ipc::BOTH,
    };
    let mut wire = vec![0; request.encoded_len()?];
    request.encode(&mut wire)?;

    let busy = registry.reserve()?;
    stage(&mut session, &mut peer, &wire).await?;
    let original = session.io.frame().ok_or(Fault::NotReady)?.as_ptr();
    let deadline = session.admission.ok_or(Fault::NotReady)?.canonical;
    assert!(!session.admit_query(query::run)?);
    let blocked = session.io.frame().ok_or(Fault::NotReady)?;
    assert_eq!(blocked, wire);
    assert_eq!(blocked.as_ptr(), original);
    assert_eq!(
        session.admission.ok_or(Fault::NotReady)?.canonical,
        deadline
    );

    drop(busy);
    assert!(session.admit_query(|raw, _, _, targets, _, _| {
        assert_eq!(raw.as_ptr(), original);
        assert_eq!(raw.bytes(), wire);
        assert_eq!(raw.retained_bytes(), wire.len());
        assert_eq!(targets.canonical, deadline);
        async move {
            drop(raw);
            QueryReport::new()
        }
    })?);
    assert!(session.io.frame().is_none());
    assert_eq!(registry.pending(), 1);

    // A repeated RID is a protocol error even with every admission slot occupied.
    stage(&mut session, &mut peer, &wire).await?;
    assert!(matches!(
        session.admit_query(query::run),
        Err(Error::Protocol(Fault::Conflict))
    ));
    assert_eq!(session.io.frame(), Some(wire.as_slice()));
    assert_eq!(registry.pending(), 1);
    Ok(())
}

async fn stage(session: &mut Session, peer: &mut TcpStream, wire: &[u8]) -> Result<(), Error> {
    peer.write_all(wire).await?;
    std::future::poll_fn(|cx| {
        while session.io.frame().is_none() {
            if !session.incoming(cx)? {
                return Poll::Pending;
            }
        }
        Poll::Ready(Ok(()))
    })
    .await
}
