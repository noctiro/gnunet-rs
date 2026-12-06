use super::*;
use crate::discovery::record::Held;
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_hello::{AbsoluteTime, HelloBuilder, MESSAGE_FIXED_LEN, SignatureCoverage};
use gnunet_peerstore_client_host::{
    Client, EndpointSource, Epoch, Filter, Instance, Limits, Progress, RecordPhase,
    clock::{RuntimeClock, SystemClock},
    ipc::{Envelope, Record, Response},
};
use gnunet_wire::official::peerstore::{
    HELLO_KEY, HELLO_SUBSYSTEM, TRANSPORT_URL_KEY, TRANSPORT_URL_SUBSYSTEM,
};
use std::{sync::Arc, time::Duration};
use tokio::{io::AsyncWriteExt, net::UnixListener};

type Failure = Box<dyn std::error::Error>;

async fn connect<'id>(client: &mut Client<'id>) -> Result<Epoch<'id>, Failure> {
    loop {
        if let Progress::Connected(epoch) = client.drive(None).await? {
            return Ok(epoch);
        }
    }
}

#[test]
fn discovery_visits_are_bounded_and_resume_after_cache_updates() -> Result<(), Failure> {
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

    let directory = gnunet_test_fixtures::private_directory()?;
    let path = directory.path().join("peerstore");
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
        10,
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

fn visit_hello_with_late_promotion<'id>(
    peer: PeerId,
    url: Provenance<'id>,
    hello: Provenance<'id>,
) -> Result<(), Failure> {
    let mut cache = Candidates::new(4, 32)?;
    cache.insert(peer, address(b"x-old")?, 10, 20, hello)?;
    cache.insert(peer, address(b"x-url")?, 10, 60, url)?;
    cache.insert(peer, address(b"x-hello")?, 10, 60, hello)?;
    cache.insert(peer, address(b"x-last")?, 10, 60, url)?;

    let quantum = NonZeroUsize::new(2).ok_or("invalid visit quantum")?;
    let prefix = cache.visit_hello(peer, 20, DiscoveryCursor::START, quantum, &mut |_| {
        Err(Error::Conflict)
    })?;
    assert!(!prefix.finished && prefix.cursor != DiscoveryCursor::START);
    assert!(cache.expire(20));
    cache.insert(peer, address(b"x-url")?, 20, 40, hello)?;

    let paused = cache.visit_hello(peer, 20, prefix.cursor, quantum, &mut |hint| {
        assert_eq!(hint.address, b"x-hello");
        Ok(VisitControl::Pause)
    })?;
    assert_eq!(paused, prefix);

    let mut count = 0;
    let resumed = cache.visit_hello(peer, 20, paused.cursor, quantum, &mut |hint| {
        assert_eq!(hint.address, b"x-hello");
        count += 1;
        Ok(VisitControl::Continue)
    })?;
    assert_eq!(count, 1);
    assert!(!resumed.finished && resumed.cursor != paused.cursor);
    let finished = cache.visit_hello(peer, 20, resumed.cursor, quantum, &mut |hint| {
        assert_eq!(
            (hint.address, hint.expires, hint.provenance),
            (b"x-url".as_slice(), 40, hello)
        );
        count += 1;
        Ok(VisitControl::Continue)
    })?;
    assert_eq!(count, 2);
    assert!(finished.finished && finished.cursor != resumed.cursor);

    // Renewing a live observation must not add another visit to this pass.
    cache.insert(peer, address(b"x-hello")?, 20, 80, hello)?;
    let renewed = cache.visit_hello(peer, 20, finished.cursor, quantum, &mut |_| {
        Err(Error::Conflict)
    })?;
    assert_eq!(renewed, finished);

    // This HELLO expires while the URL still owns the same cache row.
    cache.insert(peer, address(b"x-url")?, 40, 50, hello)?;
    let revived = cache.visit_hello(peer, 40, finished.cursor, quantum, &mut |hint| {
        assert_eq!((hint.address, hint.expires), (b"x-url".as_slice(), 50));
        count += 1;
        Ok(VisitControl::Continue)
    })?;
    assert_eq!(count, 3);
    assert!(revived.finished && revived.cursor != finished.cursor);
    Ok(())
}

async fn exercise() -> Result<(), Failure> {
    let directory = gnunet_test_fixtures::private_directory()?;
    let path = directory.path().join("peerstore");
    let listener = UnixListener::bind(&path)?;
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let source = || EndpointSource::unix_with_clock(path.clone(), clock.clone());
    let lifetime = clock.sample()?.now.as_micros() + 5_000_000;
    let first = PeerId([8; 32]);
    let other = PeerId([2; 32]);
    let url_filter = Filter {
        peer: Some(first.0),
        subsystem: Some(TRANSPORT_URL_SUBSYSTEM),
        key: Some(TRANSPORT_URL_KEY),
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

    visit_hello_with_late_promotion(first, url, hello)?;
    let mut cache = Candidates::new(3, 10)?;
    cache.insert(first, address(b"x-a")?, 20, 60, url)?;
    cache.insert(first, address(b"x-a")?, 20, 30, hello)?;
    cache.insert(first, address(b"x-a")?, 20, 90, url)?;
    cache.insert(other, address(b"x-a")?, 20, 40, url)?;
    cache.insert(first, address(b"x-b")?, 20, 70, url)?;
    assert_eq!(
        cache.insert(other, address(b"x-x")?, 20, 75, url),
        Err(IngestError::CacheFull)
    );
    let candidate = cache.find(first, b"x-a").ok_or("missing renewed address")?;
    assert_eq!((candidate.expires, candidate.provenance), (90, url));

    let quantum = NonZeroUsize::new(2).ok_or("invalid visit quantum")?;
    assert_eq!(
        cache.visit(
            first,
            20,
            DiscoveryCursor::from_position(1, 1),
            quantum,
            &mut |_| Err(Error::Conflict)
        ),
        Err(Error::InvalidInput)
    );
    let paused = cache.visit(first, 20, DiscoveryCursor::START, quantum, &mut |address| {
        Ok(if address == b"x-a" {
            VisitControl::Continue
        } else {
            VisitControl::Pause
        })
    })?;
    assert!(paused.cursor != DiscoveryCursor::START && !paused.finished);
    let mut hints = Vec::new();
    let hello_visit =
        cache.visit_hello(first, 20, DiscoveryCursor::START, quantum, &mut |hint| {
            hints.push((hint.address.to_vec(), hint.expires, hint.provenance));
            Ok(VisitControl::Continue)
        })?;
    assert_eq!(hints, [(b"x-a".to_vec(), 30, hello)]);
    assert!(hello_visit.finished);
    let expired_hello =
        cache.visit_hello(first, 30, DiscoveryCursor::START, quantum, &mut |_| {
            Err(Error::Conflict)
        })?;
    assert_eq!(expired_hello, hello_visit);

    assert!(cache.expire(40));
    assert_eq!(
        cache.insert(other, address(b"x-big")?, 40, 80, url),
        Err(IngestError::CacheFull)
    );
    cache.insert(other, address(b"x-xx")?, 40, 80, url)?;
    cache.remove_peer(other);
    assert!(cache.find(other, b"x-xx").is_none());
    let mut next = Vec::new();
    let resumed = cache.visit(first, 40, paused.cursor, quantum, &mut |address| {
        next.push(address.to_vec());
        Ok(VisitControl::Continue)
    })?;
    assert_eq!(next, [b"x-b".to_vec()]);
    assert!(resumed.cursor != paused.cursor && resumed.finished);

    assert!(cache.expire(90));
    cache.insert(first, address(b"x-next")?, 90, 95, url)?;
    let latest = cache.visit(first, 90, resumed.cursor, quantum, &mut |address| {
        assert_eq!(address, b"x-next");
        Ok(VisitControl::Continue)
    })?;
    assert!(latest.cursor != resumed.cursor && latest.finished);
    Ok(())
}
