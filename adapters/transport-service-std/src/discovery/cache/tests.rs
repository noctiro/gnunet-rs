use super::*;
use crate::discovery::{HELLO_KEY, HELLO_SUBSYSTEM, URL_KEY, URL_SUBSYSTEM, record::Held};
use gnunet_crypto::EddsaPrivateKey;
use gnunet_hello::{AbsoluteTime, HelloBuilder, MESSAGE_FIXED_LEN, SignatureCoverage};
use gnunet_peerstore_client_host::{
    Client, EndpointSource, Epoch, Filter, Instance, Limits, Progress, RecordPhase,
    clock::{RuntimeClock, SystemClock},
    ipc::{Envelope, Record, Response},
};
use std::{
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::{io::AsyncWriteExt, net::UnixListener};

type Failure = Box<dyn std::error::Error>;

struct Directory(PathBuf);

impl Directory {
    fn new() -> Result<Self, Failure> {
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_nanos();
        let path = PathBuf::from(format!("/tmp/gdc-{}-{stamp}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _cleanup = std::fs::remove_dir_all(&self.0);
    }
}

async fn connect<'id>(client: &mut Client<'id>) -> Result<Epoch<'id>, Failure> {
    loop {
        if let Progress::Connected(epoch) = client.drive(None).await? {
            return Ok(epoch);
        }
    }
}

#[test]
fn candidacy_survives_expiry_compaction_without_aliasing_cursors() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { tokio::time::timeout(Duration::from_secs(5), exercise()).await? })
}

#[test]
fn retained_hello_resumes_at_the_capacity_blocked_address() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            for unordered in [false, true] {
                tokio::time::timeout(Duration::from_secs(5), retained_hello(unordered)).await??;
            }
            Ok(())
        })
}

async fn retained_hello(unordered: bool) -> Result<(), Failure> {
    use crate::discovery::Limits as DiscoveryLimits;
    use gnunet_hello::SignatureProfile;

    let directory = Directory::new()?;
    let path = directory.0.join("peerstore");
    let listener = UnixListener::bind(&path)?;
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let deadline = clock.sample()?.now.as_micros() + 5_000_000;
    let mut instance = Instance::new();
    let mut monitor = Client::new_monitor(
        &mut instance,
        EndpointSource::unix_with_clock(path, clock),
        Limits::default(),
    )?;
    let key = EddsaPrivateKey::from_seed([9; 32]);
    let peer = PeerId(*key.public_key().as_bytes());
    let operation = monitor.monitor(
        Filter {
            peer: Some(peer.0),
            subsystem: Some(HELLO_SUBSYSTEM),
            key: Some(HELLO_KEY),
        },
        true,
        deadline,
    )?;
    let epoch = connect(&mut monitor).await?;
    let (mut socket, _) = listener.accept().await?;
    while !matches!(monitor.drive(None).await?, Progress::Written { .. }) {}

    let profile = SignatureProfile::DeterministicPidDerivation;
    let mut scratch = [0; 64];
    let mut builder = HelloBuilder::new(
        &mut scratch,
        gnunet_hello::Limits {
            maximum_input_bytes: 256,
            maximum_addresses: 2,
            maximum_address_bytes: 64,
        },
    );
    builder.add_address(b"tcp://a")?;
    builder.add_address(b"tcp://z")?;
    let hello = builder.sign(&key, AbsoluteTime::from_micros(60), profile)?;
    let mut message = [0; 256];
    let len = hello.encode_message(&mut message)?;
    if unordered {
        message[MESSAGE_FIXED_LEN..len].copy_from_slice(b"tcp://a\0tcp://z\0");
    }
    // The extra RECORD bytes are outside the verified HELLO and cannot be ingested.
    let response = Response::Record(Envelope {
        rid: 0,
        options: 0,
        reserved: 0,
        record: Record {
            peer: peer.0,
            expiry: 80,
            subsystem: Some(HELLO_SUBSYSTEM),
            key: Some(HELLO_KEY),
            value: &message[..len + 1],
        },
    });
    let mut frame = vec![0; response.encoded_len()?];
    response.encode(&mut frame)?;
    socket.write_all(&frame).await?;
    let observation = loop {
        if let Progress::Record(observation) = monitor.drive(None).await? {
            break observation;
        }
    };
    assert_eq!(observation.bytes(), frame);
    assert_eq!(monitor.credit(operation)?, 0);

    let mut input = Held::new(observation);
    let bounds = DiscoveryLimits {
        record_quantum: NonZeroUsize::MIN,
        signature_profile: profile,
        ..DiscoveryLimits::default()
    };
    let mut cache = Candidates::new(2, 64)?;
    cache.insert(
        PeerId([3; 32]),
        address(b"tcp-busy")?,
        20,
        Provenance::Url { operation, epoch },
    )?;
    assert!(!input.ingest_hello(peer, bounds, 10, &mut cache)?);
    assert!(cache.find(peer, b"tcp-z").is_some());
    assert_eq!(
        input.ingest_hello(peer, bounds, 10, &mut cache),
        Err(IngestError::CacheFull)
    );
    assert!(cache.find(peer, b"tcp-a").is_none());
    assert!(cache.expire(20));
    assert!(input.ingest_hello(peer, bounds, 20, &mut cache)?);
    let candidate = cache
        .find(peer, b"tcp-a")
        .ok_or("missing resumed address")?;
    assert_eq!(candidate.expires, 60);
    assert_eq!(
        candidate.provenance,
        Provenance::Hello {
            operation,
            epoch,
            coverage: SignatureCoverage::MetadataAndAddresses,
            phase: RecordPhase::Initial,
        }
    );
    assert_eq!(
        input.ingest_hello(peer, bounds, 60, &mut cache),
        Err(IngestError::Rejected(Error::Timeout))
    );
    Ok(())
}

fn address(bytes: &[u8]) -> Result<NativeAddress<'_>, Error> {
    NativeAddress::from_bytes(bytes, 64)
}

async fn exercise() -> Result<(), Failure> {
    let directory = Directory::new()?;
    let path = directory.0.join("peerstore");
    let listener = UnixListener::bind(&path)?;
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let source = || EndpointSource::unix_with_clock(path.clone(), clock.clone());
    let lifetime = clock.sample()?.now.as_micros() + 5_000_000;
    let first = PeerId([8; 32]);
    let other = PeerId([2; 32]);
    let url_filter = Filter {
        peer: Some(first.0),
        subsystem: Some(URL_SUBSYSTEM),
        key: Some(URL_KEY),
    };
    let hello_filter = Filter {
        subsystem: Some(HELLO_SUBSYSTEM),
        key: Some(HELLO_KEY),
        ..url_filter
    };
    let mut query = Instance::new();
    let mut monitor = Instance::new();
    let mut query = Client::new(&mut query, source(), Limits::default())?;
    let mut monitor = Client::new_monitor(&mut monitor, source(), Limits::default())?;
    let url = Provenance::Url {
        operation: query.iterate(url_filter, lifetime)?,
        epoch: connect(&mut query).await?,
    };
    let (_query_socket, _) = listener.accept().await?;
    let hello = Provenance::Hello {
        operation: monitor.monitor(hello_filter, true, lifetime)?,
        epoch: connect(&mut monitor).await?,
        coverage: SignatureCoverage::MetadataOnly,
        phase: RecordPhase::Initial,
    };
    let (_monitor_socket, _) = listener.accept().await?;

    let mut cache = Candidates::new(3, 10)?;
    cache.insert(first, address(b"x-a")?, 60, url)?;
    cache.insert(other, address(b"x-a")?, 40, url)?;
    cache.insert(first, address(b"x-b")?, 70, url)?;
    assert_eq!(
        cache.insert(other, address(b"x-x")?, 75, url),
        Err(IngestError::CacheFull)
    );
    cache.insert(first, address(b"x-a")?, 30, hello)?;
    cache.insert(first, address(b"x-a")?, 90, url)?;
    let candidate = cache.find(first, b"x-a").ok_or("missing renewed address")?;
    assert_eq!((candidate.expires, candidate.provenance), (90, url));

    let quantum = NonZeroUsize::new(2).ok_or("invalid visit quantum")?;
    let paused = cache.visit(first, 20, 0, quantum, &mut |address| {
        Ok(if address == b"x-a" {
            VisitControl::Continue
        } else {
            VisitControl::Pause
        })
    })?;
    assert!(paused.cursor > 0 && !paused.finished);
    let mut hints = Vec::new();
    let hello_visit = cache.visit_hello(first, 20, 0, quantum, &mut |hint| {
        hints.push((hint.address.to_vec(), hint.expires, hint.provenance));
        Ok(VisitControl::Continue)
    })?;
    assert_eq!(hints, [(b"x-a".to_vec(), 30, hello)]);
    assert!(hello_visit.finished);
    let expired_hello = cache.visit_hello(first, 30, 0, quantum, &mut |_| Err(Error::Conflict))?;
    assert_eq!(
        expired_hello,
        Visit {
            cursor: 0,
            finished: true
        }
    );

    assert!(cache.expire(40));
    assert_eq!(
        cache.insert(other, address(b"x-big")?, 80, url),
        Err(IngestError::CacheFull)
    );
    cache.insert(other, address(b"x-xx")?, 80, url)?;
    cache.remove_peer(other);
    assert!(cache.find(other, b"x-xx").is_none());
    let mut next = Vec::new();
    let resumed = cache.visit(first, 40, paused.cursor, quantum, &mut |address| {
        next.push(address.to_vec());
        Ok(VisitControl::Continue)
    })?;
    assert_eq!(next, [b"x-b".to_vec()]);
    assert!(resumed.finished && resumed.cursor > paused.cursor);

    assert!(cache.expire(90));
    cache.insert(first, address(b"x-next")?, 95, url)?;
    let latest = cache.visit(first, 90, resumed.cursor, quantum, &mut |address| {
        assert_eq!(address, b"x-next");
        Ok(VisitControl::Continue)
    })?;
    assert!(latest.finished && latest.cursor > resumed.cursor);
    Ok(())
}
