use super::*;
use gnunet_pils::{HelloLimits, MasterKey, Profile, Service, client};
use gnunet_service_runtime::{
    clock::{RuntimeClock, SystemClock},
    local::{Listener, Stream},
};
use gnunet_wire::official::{HEADER_LEN, MessageHeader};
use std::{path::PathBuf, sync::Arc};
use tokio::io::AsyncReadExt;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct TestDirectory(PathBuf);
impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn writes_current_pils_hello_and_refreshes_it_on_the_original_socket() -> Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { tokio::time::timeout(Duration::from_secs(5), exercise()).await? })
}

async fn exercise() -> Result<()> {
    let path = std::env::temp_dir().join(format!("cadet-ad-{}", std::process::id()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir(&path)?;
    let directory = TestDirectory(path);
    let socket = directory.0.join("dht");
    let listener = Listener::bind(&socket)?;
    let clock = Arc::new(SystemClock);
    let now = clock.sample()?.now;
    let mut instance = dht::Instance::new();
    let mut dht_client = dht::Client::new(
        &mut instance,
        dht::EndpointSource::unix_with_clock(socket, clock),
        dht::Limits::default(),
    )?;
    let (connection, accepted) = tokio::join!(dht_client.drive(None), listener.accept());
    assert!(matches!(connection?, dht::Progress::Connected(_)));
    let (mut server, _) = accepted?;

    let limits = HelloLimits {
        maximum_input_bytes: 4096,
        maximum_address_bytes: 2048,
        maximum_addresses: 16,
    };
    let profile = Profile::Reference029;
    let mut pils_instance = client::Instance::new();
    let mut observer = client::Client::<1, 128, 4096>::new(&mut pils_instance, profile, limits)?;
    let epoch = observer.begin_connection(now)?;
    let service =
        |at: u64| Service::<4096>::new(MasterKey::from_seed([0x57; 32]), profile, at, limits);
    let initial = service(now.as_micros())?;
    observer.receive(
        epoch,
        &mut initial.announcement().to_vec(),
        &mut [0; 2048],
        now,
    )?;
    let interval = Duration::from_secs(4);
    let started = Instant::now();
    let mut publisher = Publisher::new(interval, Duration::from_secs(1), 4096);
    let mut report = Report::default();
    let first = observer.announcement();
    assert!(!publisher.refresh(&mut dht_client, first, now, started)?);
    publisher.submit(&mut dht_client, first, now, started, 7, &mut report)?;
    assert!(publisher.pending.is_none());
    let first_due = started + CHANGE_DELAY;
    publisher.submit(&mut dht_client, first, now, first_due, 7, &mut report)?;
    assert!(publisher.pending.is_some());

    // Before the first operation issues any bytes, replace its signed HELLO.
    let replacement = service(now.as_micros() + 1_000_000)?;
    observer.receive(
        epoch,
        &mut replacement.announcement().to_vec(),
        &mut [0; 2048],
        now,
    )?;
    let current = observer.announcement().ok_or(Error::NotReady)?;
    assert!(!publisher.refresh(&mut dht_client, Some(current), now, first_due)?);
    assert!(publisher.pending.is_none());
    let second_due = first_due + CHANGE_DELAY;
    for due in [second_due, second_due + interval] {
        publisher.submit(&mut dht_client, Some(current), now, due, 7, &mut report)?;
        loop {
            if let dht::Progress::Completed(completion) = dht_client.drive(None).await? {
                publisher.complete(completion, &mut report)?;
                break;
            }
        }
        assert_put(&mut server, current).await?;
    }
    assert_eq!(report.written, 2);

    // A forward clock change expires a queued PUT before issuance. A rollback
    // cannot reauthorize that same PILS revision.
    let next = second_due + interval * 2;
    publisher.submit(&mut dht_client, Some(current), now, next, 7, &mut report)?;
    assert!(publisher.pending.is_some());
    assert!(!publisher.refresh(
        &mut dht_client,
        Some(current),
        current.identity().expiration(),
        next
    )?);
    assert!(publisher.pending.is_none());
    publisher.submit(
        &mut dht_client,
        Some(current),
        now,
        next + interval,
        7,
        &mut report,
    )?;
    assert!(publisher.pending.is_none());
    Ok(())
}

async fn assert_put(server: &mut Stream, current: Announcement<'_, '_>) -> Result<()> {
    let mut header = [0; HEADER_LEN];
    server.read_exact(&mut header).await?;
    let decoded = MessageHeader::decode(&header)?;
    let mut bytes = vec![0; decoded.size()];
    bytes[..HEADER_LEN].copy_from_slice(&header);
    server.read_exact(&mut bytes[HEADER_LEN..]).await?;
    let dht::ipc::Request::Put(put) = dht::ipc::Request::decode(&bytes)? else {
        return Err(Error::Malformed.into());
    };
    assert_eq!(put.block_type, 13);
    assert_eq!(put.options, 3);
    assert_eq!(put.replication, 7);
    assert_eq!(put.expiration, current.identity().expiration());
    assert_eq!(
        *put.key,
        gnunet_hash::hash512(current.identity().peer().as_bytes())
    );
    assert_eq!(put.payload, current.block());
    Ok(())
}
