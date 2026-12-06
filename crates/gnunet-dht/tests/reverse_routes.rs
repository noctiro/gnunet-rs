//! Reverse route order, deadlines and original RESULT fanout.

use core::num::NonZeroUsize;
use gnunet_block::{
    BlockType,
    bloom::{BloomGroup, NativeEndian},
    plugins::{Context, Plugin, Work},
};
use gnunet_dht::{
    network::{self, Limits as NetworkLimits, NetworkOwner, Policy},
    path,
    routing::Estimate,
    service::{
        BuiltinBlocks, CacheAction, CacheQueueLimits, CacheRequest, CacheRow, Instance, Limits,
        LocalOwner,
    },
};
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_hash::hash512;
use gnunet_types::{Entropy, Error};
use gnunet_wire::official::{
    AbsoluteTime,
    dht::{
        GET_FIXED_LEN, GetMessage, PATH_ELEMENT_LEN, Path, PutMessage, ResultMessage, RouteOptions,
        ipc,
    },
};

struct FixedEntropy;
impl Entropy for FixedEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        bytes.fill(0);
        Ok(())
    }
}

fn get(key: u8) -> Result<[u8; GET_FIXED_LEN], Error> {
    route_get(key, RouteOptions::NONE)
}

fn route_get(key: u8, options: RouteOptions) -> Result<[u8; GET_FIXED_LEN], Error> {
    get_for(BlockType::TEST, &[key; 64], options)
}

fn get_for(
    kind: BlockType,
    key: &[u8; 64],
    options: RouteOptions,
) -> Result<[u8; GET_FIXED_LEN], Error> {
    let mut wire = [0; GET_FIXED_LEN];
    GetMessage {
        block_type: kind.0,
        options,
        hop_count: 0,
        desired_replication_level: 1,
        peer_bloom: &[255; 128],
        key,
        result_filter: &[],
        extended_query: &[],
    }
    .encode(&mut wire)?;
    Ok(wire)
}

fn blocks(plugins: &[Plugin]) -> BuiltinBlocks<'_, '_> {
    BuiltinBlocks {
        context: Context::new(plugins, NativeEndian::native()),
        work: Work {
            hello: gnunet_hello::Scratch::Fixed(&mut []),
            hello_limits: gnunet_hello::Limits {
                maximum_input_bytes: 65535,
                maximum_address_bytes: 65535,
                maximum_addresses: 1024,
            },
            hello_profile: gnunet_hello::SignatureProfile::Gnunet029,
            pow: gnunet_block::revocation::Scratch::Fixed(&mut []),
        },
    }
}

fn external(instance: &mut Instance) -> Result<NetworkOwner<'_>, Error> {
    NetworkOwner::new(
        LocalOwner::with_external_cache(
            instance,
            Limits::default(),
            CacheQueueLimits {
                requests: NonZeroUsize::new(4).ok_or(Error::InvalidInput)?,
                bytes: NonZeroUsize::new(4096).ok_or(Error::InvalidInput)?,
            },
        )?,
        [1; 32],
        NetworkLimits::default(),
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )
}

fn fetched_row(payload: &[u8]) -> CacheRow {
    let hash = hash512(payload);
    CacheRow {
        key: hash,
        kind: BlockType::FS_DBLOCK.0,
        options: 0,
        expiration: 100,
        hash,
        payload: payload.to_vec(),
        put_path: Vec::new(),
        truncated_peer: None,
        routing_identity: None,
    }
}

fn cache_request<'id>(owner: &mut NetworkOwner<'id>) -> Result<CacheRequest<'id>, Error> {
    match owner.take_cache_action() {
        Some(CacheAction::Lookup(original)) => Ok(original),
        _ => Err(Error::NotFound),
    }
}

#[test]
fn external_cache_replies_only_to_the_original_local_request() -> Result<(), Error> {
    const PAYLOAD: &[u8] = b"external cache value";
    let mut instance = Instance::new();
    let mut owner = external(&mut instance)?;
    let mut blocks = blocks(&[Plugin::Fs]);
    let mut entropy = FixedEntropy;
    let publisher = owner.connect_client()?;
    let key = hash512(PAYLOAD);
    let mut wire = [0; ipc::PUT_FIXED_LEN + PAYLOAD.len()];
    ipc::Put {
        block_type: BlockType::FS_DBLOCK.0,
        options: 0,
        replication: 1,
        key: &key,
        expiration: AbsoluteTime::from_micros(100),
        payload: PAYLOAD,
    }
    .encode(&mut wire)?;
    owner.ingest_client(publisher, &wire, 1, &mut blocks, &mut entropy)?;
    let Some(CacheAction::Store(row)) = owner.take_cache_action() else {
        return Err(Error::NotFound);
    };
    assert_eq!(row.hash, key);
    assert_eq!(row.payload.bytes(), PAYLOAD);
    assert_eq!(owner.local_snapshot().cache_records, 0);

    let request = ipc::Get {
        options: u32::from(RouteOptions::FIND_APPROXIMATE.bits()),
        replication: 1,
        block_type: BlockType::FS_DBLOCK.0,
        key: &key,
        id: ipc::RequestId([4; 8]),
        extended_query: &[],
    };
    let mut wire = [0; ipc::GET_FIXED_LEN];
    request.encode(&mut wire)?;
    owner.ingest_client(publisher, &wire, 2, &mut blocks, &mut entropy)?;
    let stale = cache_request(&mut owner)?;
    let mut stop = [0; ipc::CONTROL_FIXED_LEN];
    ipc::Stop {
        key: &key,
        id: request.id,
    }
    .encode(&mut stop)?;
    owner.ingest_client(publisher, &stop, 3, &mut blocks, &mut entropy)?;
    owner.ingest_client(publisher, &wire, 4, &mut blocks, &mut entropy)?;
    let original = cache_request(&mut owner)?;
    assert_eq!(original.lookup().key, key);
    assert!(!original.lookup().approximate);
    owner.stage_cache_lookup(stale, vec![fetched_row(PAYLOAD)], 5)?;
    assert!(!owner.step_cache_lookup(5, NonZeroUsize::MIN, &mut blocks)?);
    assert!(owner.take_local_output().is_none());

    let observer = owner.connect_client()?;
    owner.ingest_client(observer, &wire, 6, &mut blocks, &mut entropy)?;
    let mut corrupt = fetched_row(PAYLOAD);
    corrupt.hash[0] ^= 1;
    let mut expired = fetched_row(PAYLOAD);
    expired.expiration = 2;
    let wrong = fetched_row(b"another key");
    let stored = fetched_row(row.payload.bytes());
    owner.stage_cache_lookup(original, vec![corrupt, expired, wrong, stored], 7)?;
    assert!(owner.step_cache_lookup(7, NonZeroUsize::MAX, &mut blocks)?);
    let output = owner.take_local_output().ok_or(Error::NotFound)?;
    assert!(output.clients().eq([publisher]));
    let result = ipc::ResultMessage::decode(output.contiguous().ok_or(Error::NotFound)?)?;
    assert_eq!(
        (result.key, result.id, result.payload),
        (&key, request.id, PAYLOAD)
    );
    assert_eq!(owner.local_snapshot().queries, 1);
    assert!(owner.take_local_output().is_none());
    Ok(())
}

#[test]
fn cache_result_yields_and_does_not_follow_a_reissued_query() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = external(&mut instance)?;
    let mut blocks = blocks(&[Plugin::Test]);
    let mut entropy = FixedEntropy;
    let client = owner.connect_client()?;
    let key = [9; 64];
    let id = ipc::RequestId([7; 8]);
    let mut get = [0; ipc::GET_FIXED_LEN];
    ipc::Get {
        options: 0,
        replication: 1,
        block_type: BlockType::TEST.0,
        key: &key,
        id,
        extended_query: &[],
    }
    .encode(&mut get)?;
    let row = |payload: &[u8]| CacheRow {
        key,
        kind: BlockType::TEST.0,
        ..fetched_row(payload)
    };
    let check_output = |owner: &mut NetworkOwner<'_>, expected: &[u8]| -> Result<(), Error> {
        let output = owner.take_local_output().ok_or(Error::NotFound)?;
        let delivery = output.deliveries().next().ok_or(Error::NotFound)?;
        let bytes = delivery.wire()?.slices().concat();
        let result = ipc::ResultMessage::decode(&bytes)?;
        assert_eq!(
            (result.key, result.id, result.payload),
            (&key, id, expected)
        );
        assert!(owner.take_local_output().is_none());
        Ok(())
    };

    owner.ingest_client(client, &get, 1, &mut blocks, &mut entropy)?;
    let request = cache_request(&mut owner)?;
    owner.stage_cache_lookup(request, vec![row(b"first"), row(b"old tail")], 2)?;
    assert!(owner.step_cache_lookup(2, NonZeroUsize::MIN, &mut blocks)?);
    check_output(&mut owner, b"first")?;

    let mut stop = [0; ipc::CONTROL_FIXED_LEN];
    ipc::Stop { key: &key, id }.encode(&mut stop)?;
    owner.ingest_client(client, &stop, 3, &mut blocks, &mut entropy)?;
    owner.ingest_client(client, &get, 4, &mut blocks, &mut entropy)?;
    assert!(owner.take_cache_action().is_none());
    assert!(owner.step_cache_lookup(5, NonZeroUsize::MIN, &mut blocks)?);
    assert!(owner.take_local_output().is_none());

    let request = cache_request(&mut owner)?;
    owner.stage_cache_lookup(request, vec![row(b"new result"), row(b"retired tail")], 6)?;
    assert!(owner.step_cache_lookup(6, NonZeroUsize::MIN, &mut blocks)?);
    check_output(&mut owner, b"new result")?;
    owner.retire_external_cache();
    assert!(!owner.step_cache_lookup(7, NonZeroUsize::MIN, &mut blocks)?);
    assert!(owner.take_local_output().is_none());
    Ok(())
}

#[test]
fn approximate_client_get_matches_peer_results_by_the_original_query() -> Result<(), Error> {
    const PAYLOAD: &[u8] = b"peer block with a different key";
    let mut instance = Instance::new();
    let mut owner = external(&mut instance)?;
    let mut blocks = blocks(&[Plugin::Fs]);
    let mut entropy = FixedEntropy;
    let client = owner.connect_client()?;
    let peer = owner.connect_peer([2; 32])?;
    let key = [9; 64];
    let actual = hash512(PAYLOAD);
    assert_ne!(actual, key);
    let id = ipc::RequestId([6; 8]);
    let mut get = [0; ipc::GET_FIXED_LEN];
    ipc::Get {
        options: u32::from(RouteOptions::FIND_APPROXIMATE.bits()),
        replication: 1,
        block_type: BlockType::FS_DBLOCK.0,
        key: &key,
        id,
        extended_query: &[],
    }
    .encode(&mut get)?;
    owner.ingest_client(client, &get, 1, &mut blocks, &mut entropy)?;
    let Some(network::Work::Send {
        kind: network::JobKind::Get,
        frame,
        ..
    }) = owner.next_work()
    else {
        return Err(Error::NotReady);
    };
    let bytes = frame.to_vec()?;
    let forwarded = GetMessage::decode(&bytes)?;
    assert_eq!(forwarded.key, &key);
    assert!(forwarded.options.contains(RouteOptions::FIND_APPROXIMATE));

    let put = PutMessage {
        block_type: BlockType::FS_DBLOCK.0,
        options: RouteOptions::NONE,
        hop_count: 0,
        desired_replication_level: 1,
        expiration: AbsoluteTime::from_micros(100),
        peer_bloom: &[255; 128],
        key: &actual,
        truncated_peer: None,
        put_path: Path::empty(),
        sender_signature: None,
        payload: PAYLOAD,
    };
    let mut bytes = vec![0; put.encoded_len()?];
    put.encode(&mut bytes)?;
    owner.ingest_peer(peer, &bytes, 2, &mut blocks, &mut entropy)?;
    assert!(owner.take_local_output().is_none());

    let result = ResultMessage {
        block_type: BlockType::FS_DBLOCK.0,
        reserved: 0,
        options: RouteOptions::NONE,
        expiration: AbsoluteTime::from_micros(100),
        key: &key,
        truncated_peer: None,
        put_path: Path::empty(),
        get_path: Path::empty(),
        sender_signature: None,
        payload: PAYLOAD,
    };
    let mut bytes = vec![0; result.encoded_len()?];
    result.encode(&mut bytes)?;
    owner.ingest_peer(peer, &bytes, 3, &mut blocks, &mut entropy)?;
    let output = owner.take_local_output().ok_or(Error::NotFound)?;
    assert!(output.clients().eq([client]));
    let result = ipc::ResultMessage::decode(output.contiguous().ok_or(Error::NotFound)?)?;
    assert_eq!((result.key, result.id, result.payload), (&key, id, PAYLOAD));
    assert!(owner.take_local_output().is_none());
    Ok(())
}

#[test]
fn external_cache_moves_only_compact_payloads_into_local_delivery() -> Result<(), Error> {
    const PAYLOAD: &[u8] = &[0x5a; 2048];
    for spare in [0, 4096, 2 * 1024 * 1024] {
        let mut instance = Instance::new();
        let mut owner = external(&mut instance)?;
        let mut blocks = blocks(&[Plugin::Fs]);
        let client = owner.connect_client()?;
        let mut row = fetched_row(PAYLOAD);
        row.payload = row.payload.into_boxed_slice().into_vec();
        row.payload
            .try_reserve_exact(spare)
            .map_err(|_| Error::Capacity)?;
        let original = row.payload.as_ptr();
        let key = row.key;
        let id = ipc::RequestId([7; 8]);
        let mut get = [0; ipc::GET_FIXED_LEN];
        ipc::Get {
            options: 0,
            replication: 1,
            block_type: BlockType::FS_DBLOCK.0,
            key: &key,
            id,
            extended_query: &[],
        }
        .encode(&mut get)?;
        owner.ingest_client(client, &get, 1, &mut blocks, &mut FixedEntropy)?;
        let request = cache_request(&mut owner)?;
        owner.stage_cache_lookup(request, vec![row], 2)?;
        assert!(owner.step_cache_lookup(2, NonZeroUsize::MIN, &mut blocks)?);

        let output = owner.take_local_output().ok_or(Error::NotFound)?;
        let mut deliveries = output.deliveries();
        let delivery = deliveries.next().ok_or(Error::NotFound)?;
        assert_eq!(delivery.client(), client);
        assert!(deliveries.next().is_none());
        let [prefix, payload] = delivery.wire()?.slices();
        assert_eq!(core::ptr::eq(payload.as_ptr(), original), spare == 0);
        let wire = [prefix, payload].concat();
        let decoded = ipc::ResultMessage::decode(&wire)?;
        assert_eq!(
            (decoded.key, decoded.id, decoded.payload),
            (&key, id, PAYLOAD)
        );
        assert_eq!(owner.local_snapshot().queries, 0);
    }
    Ok(())
}

#[test]
fn peer_cache_completion_uses_the_current_reverse_route() -> Result<(), Error> {
    for spare in [0, 4096] {
        check_peer_cache_completion(spare)?;
    }
    Ok(())
}

fn check_peer_cache_completion(spare: usize) -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = external(&mut instance)?;
    let mut blocks = blocks(&[Plugin::Fs]);
    let mut entropy = FixedEntropy;
    let peer = owner.connect_peer([2; 32])?;
    let mut row = fetched_row(b"other key in approximate lookup");
    row.payload = row.payload.into_boxed_slice().into_vec();
    row.payload
        .try_reserve_exact(spare)
        .map_err(|_| Error::Capacity)?;
    let original_payload = row.payload.as_ptr();
    let key = [9; 64];
    let options = RouteOptions::FIND_APPROXIMATE | RouteOptions::DEMULTIPLEX_EVERYWHERE;
    let wire = get_for(BlockType::FS_DBLOCK, &key, options)?;
    owner.ingest_peer(peer, &wire, 1, &mut blocks, &mut entropy)?;
    let stale = cache_request(&mut owner)?;
    owner.ingest_peer(peer, &wire, 2, &mut blocks, &mut entropy)?;
    let current = cache_request(&mut owner)?;
    assert!(current.lookup().approximate);
    owner.stage_cache_lookup(stale, vec![fetched_row(&row.payload)], 3)?;
    assert!(!owner.step_cache_lookup(3, NonZeroUsize::MIN, &mut blocks)?);
    assert!(owner.next_work().is_none());
    owner.stage_cache_lookup(current, vec![row], 4)?;
    assert!(owner.step_cache_lookup(4, NonZeroUsize::MIN, &mut blocks)?);
    let Some(network::Work::Send {
        peer: original,
        kind,
        frame,
        ..
    }) = owner.next_work()
    else {
        return Err(Error::NotReady);
    };
    let transferred = core::ptr::eq(frame.slices()[1].as_ptr(), original_payload);
    assert_eq!(transferred, spare == 0);
    let bytes = frame.to_vec()?;
    let result = ResultMessage::decode(&bytes)?;
    assert_eq!(
        (original, kind, result.key),
        (peer, network::JobKind::Result, &key)
    );
    assert_eq!(result.payload, b"other key in approximate lookup");
    assert_eq!(owner.snapshot().routes, 0);
    Ok(())
}

#[test]
fn forwarding_a_put_can_finish_the_queries_that_owned_the_previous_queue() -> Result<(), Error> {
    const QUERIES: u64 = 12;
    const PAYLOAD: &[u8] = b"one terminal reply for all waiting FS queries";
    let mut instance = Instance::new();
    let mut owner = NetworkOwner::new(
        LocalOwner::new(&mut instance, Limits::default())?,
        [1; 32],
        NetworkLimits::default(),
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )?;
    let mut blocks = blocks(&[Plugin::Fs]);
    let mut entropy = FixedEntropy;
    let client = owner.connect_client()?;
    let source = owner.connect_peer([2; 32])?;
    let destination = owner.connect_peer([3; 32])?;
    let key = hash512(PAYLOAD);
    for serial in 0..QUERIES {
        let mut input = [0; ipc::GET_FIXED_LEN];
        ipc::Get {
            options: 0,
            replication: 1,
            block_type: BlockType::FS_DBLOCK.0,
            key: &key,
            id: ipc::RequestId(serial.to_be_bytes()),
            extended_query: &[],
        }
        .encode(&mut input)?;
        owner.ingest_client(client, &input, 1, &mut blocks, &mut entropy)?;
    }
    assert_eq!(owner.snapshot().jobs, QUERIES as usize);

    let put = PutMessage {
        block_type: BlockType::FS_DBLOCK.0,
        options: RouteOptions::NONE,
        hop_count: 0,
        desired_replication_level: 1,
        expiration: AbsoluteTime::from_micros(10_000_000),
        peer_bloom: &[0; 128],
        key: &key,
        truncated_peer: None,
        put_path: Path::empty(),
        sender_signature: None,
        payload: PAYLOAD,
    };
    let mut input = vec![0; put.encoded_len()?];
    put.encode(&mut input)?;
    assert_eq!(
        owner.ingest_peer(source, &input, 2, &mut blocks, &mut entropy)?,
        network::Outcome::Put
    );
    assert_eq!(owner.local_snapshot().queries, 0);
    assert_eq!(owner.local_snapshot().output_frames, QUERIES as usize);
    assert_eq!(owner.snapshot().jobs, 1);
    let Some(network::Work::Send {
        job,
        peer,
        kind,
        frame,
        ..
    }) = owner.next_work()
    else {
        return Err(Error::NotReady);
    };
    assert_eq!((peer, kind), (destination, network::JobKind::Put));
    assert_eq!(PutMessage::decode(&frame.to_vec()?)?.payload, PAYLOAD);
    owner.admitted(job, peer)?;

    let output = owner.take_local_output().ok_or(Error::NotReady)?;
    let mut deliveries = output.deliveries();
    for serial in 0..QUERIES {
        let delivery = deliveries.next().ok_or(Error::NotReady)?;
        assert_eq!(delivery.client(), client);
        let mut wire = [0; ipc::RESULT_FIXED_LEN + PAYLOAD.len()];
        delivery.wire()?.encode(&mut wire)?;
        let result = ipc::ResultMessage::decode(&wire)?;
        assert_eq!(result.id, ipc::RequestId(serial.to_be_bytes()));
        assert_eq!(result.payload, PAYLOAD);
    }
    assert!(deliveries.next().is_none());
    assert_eq!(owner.local_snapshot().output_frames, 0);
    owner.tick(3, &mut blocks, &mut entropy)?;
    assert!(owner.next_work().is_none());
    Ok(())
}

#[test]
fn rollback_does_not_reorder_eviction_or_renew_an_original_deadline() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = NetworkOwner::new(
        LocalOwner::new(&mut instance, Limits::default())?,
        [1; 32],
        NetworkLimits {
            routes: 3,
            route_lifetime_micros: 10,
            ..NetworkLimits::default()
        },
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )?;
    let mut blocks = blocks(&[Plugin::Test]);
    let mut entropy = FixedEntropy;
    let first = owner.connect_peer([2; 32])?;
    let second = owner.connect_peer([3; 32])?;
    for (peer, key, now) in [(first, 1, 100), (second, 2, 10), (first, 3, 60)] {
        owner.ingest_peer(peer, &get(key)?, now, &mut blocks, &mut entropy)?;
    }
    assert_eq!(owner.next_wakeup(), Some(20));
    owner.ingest_peer(second, &get(2)?, 15, &mut blocks, &mut entropy)?;
    owner.ingest_peer(first, &get(1)?, 80, &mut blocks, &mut entropy)?;
    assert_eq!(owner.snapshot().routes, 3);
    assert_eq!(owner.next_wakeup(), Some(20));

    // The newest route evicts the first admission even though it expires last.
    owner.ingest_peer(second, &get(4)?, 70, &mut blocks, &mut entropy)?;
    assert_eq!(owner.snapshot().routes, 3);
    owner.tick(19, &mut blocks, &mut entropy)?;
    assert_eq!(owner.snapshot().routes, 3);
    owner.tick(20, &mut blocks, &mut entropy)?;
    assert_eq!(owner.snapshot().routes, 2);
    assert_eq!(owner.next_wakeup(), Some(70));
    owner.tick(70, &mut blocks, &mut entropy)?;
    assert_eq!(owner.snapshot().routes, 1);
    assert_eq!(owner.next_wakeup(), Some(80));
    owner.tick(80, &mut blocks, &mut entropy)?;
    assert_eq!(owner.snapshot().routes, 0);
    assert_eq!(owner.next_wakeup(), None);

    owner.ingest_peer(first, &get(5)?, 100, &mut blocks, &mut entropy)?;
    owner.ingest_peer(second, &get(6)?, 10, &mut blocks, &mut entropy)?;
    assert_eq!(owner.next_wakeup(), Some(20));
    owner.disconnect_peer(second)?;
    assert_eq!(owner.snapshot().routes, 1);
    assert_eq!(owner.next_wakeup(), Some(110));
    Ok(())
}

#[test]
fn repeated_result_is_filtered_only_on_routes_that_saw_it() -> Result<(), Error> {
    const KEY: u8 = 7;
    let mut instance = Instance::new();
    let mut owner = NetworkOwner::new(
        LocalOwner::new(&mut instance, Limits::default())?,
        [1; 32],
        NetworkLimits {
            cache_results: false,
            ..NetworkLimits::default()
        },
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )?;
    let mut blocks = blocks(&[Plugin::Test]);
    let mut entropy = FixedEntropy;
    let sender = owner.connect_peer([2; 32])?;
    let first = owner.connect_peer([3; 32])?;
    let second = owner.connect_peer([4; 32])?;
    let get = get(KEY)?;
    let result = ResultMessage {
        block_type: 8,
        reserved: 0,
        options: RouteOptions::NONE,
        expiration: AbsoluteTime::from_micros(10_000),
        key: &[KEY; 64],
        truncated_peer: None,
        put_path: Path::empty(),
        get_path: Path::empty(),
        sender_signature: None,
        payload: &[0x5a; 4096],
    };
    let mut bytes = vec![0; result.encoded_len()?];
    result.encode(&mut bytes)?;

    for (peer, now) in [(first, 1), (second, 3)] {
        owner.ingest_peer(peer, &get, now, &mut blocks, &mut entropy)?;
        assert_eq!(
            owner.ingest_peer(sender, &bytes, now + 1, &mut blocks, &mut entropy)?,
            network::Outcome::Result
        );
        let Some(network::Work::Send {
            job,
            peer: destination,
            frame,
            ..
        }) = owner.next_work()
        else {
            return Err(Error::NotFound);
        };
        assert_eq!(destination, peer);
        assert_eq!(frame.slices()[1], result.payload);
        assert_eq!(owner.snapshot().jobs, 1);
        owner.admitted(job, destination)?;
    }

    assert_eq!(owner.snapshot().routes, 2);
    owner.ingest_peer(sender, &bytes, 5, &mut blocks, &mut entropy)?;
    assert!(owner.next_work().is_none());
    Ok(())
}

#[test]
fn hello_results_use_the_verified_peer_key_on_each_approximate_route() -> Result<(), Error> {
    use gnunet_hello::{HelloBuilder, Scratch, SignatureProfile};

    let mut instance = Instance::new();
    let mut owner = NetworkOwner::new(
        LocalOwner::new(&mut instance, Limits::default())?,
        [1; 32],
        NetworkLimits {
            cache_results: false,
            ..NetworkLimits::default()
        },
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )?;
    let mut scratch = [0; 64];
    let mut blocks = blocks(&[Plugin::Dht]);
    let profile = SignatureProfile::DeterministicPidDerivation;
    blocks.work.hello_profile = profile;
    blocks.work.hello = Scratch::Fixed(&mut scratch);
    let mut entropy = FixedEntropy;
    let sender = owner.connect_peer([2; 32])?;
    let first = owner.connect_peer([3; 32])?;
    let second = owner.connect_peer([4; 32])?;
    let query_key = [7; 64];
    let get = get_for(
        BlockType::DHT_HELLO,
        &query_key,
        RouteOptions::FIND_APPROXIMATE,
    )?;
    for peer in [first, second] {
        owner.ingest_peer(peer, &get, 90, &mut blocks, &mut entropy)?;
    }

    let key = EddsaPrivateKey::from_seed([17; 32]);
    let mut addresses = [0; 64];
    let mut builder = HelloBuilder::new(&mut addresses, blocks.work.hello_limits);
    builder.add_address(b"tcp://127.0.0.1:2086")?;
    let result = |key: &EddsaPrivateKey, expires, invalid: bool| -> Result<Vec<u8>, Error> {
        let hello = builder.sign(key, AbsoluteTime::from_micros(expires), profile)?;
        let mut payload = vec![0; hello.block_len()?];
        hello.encode_block(&mut payload)?;
        if invalid {
            // Leave the address syntactically valid, but change a signed byte.
            *payload
                .get_mut(gnunet_hello::BLOCK_HEADER_LEN)
                .ok_or(Error::Truncated)? = b'u';
        }
        let frame = ResultMessage {
            block_type: BlockType::DHT_HELLO.0,
            reserved: 0,
            options: RouteOptions::NONE,
            expiration: AbsoluteTime::from_micros(10_000),
            key: &query_key,
            truncated_peer: None,
            put_path: Path::empty(),
            get_path: Path::empty(),
            sender_signature: None,
            payload: &payload,
        };
        let mut bytes = vec![0; frame.encoded_len()?];
        frame.encode(&mut bytes)?;
        Ok(bytes)
    };

    let rejected = result(&key, 100, true)?;
    let accepted = result(&key, 100, false)?;
    let before = owner.snapshot();
    assert_eq!(
        owner.ingest_peer(sender, &rejected, 100, &mut blocks, &mut entropy),
        Err(Error::Authentication)
    );
    assert_eq!(owner.snapshot(), before);
    owner.ingest_peer(sender, &accepted, 100, &mut blocks, &mut entropy)?;
    for expected in [first, second] {
        let Some(network::Work::Send {
            job, peer, frame, ..
        }) = owner.next_work()
        else {
            return Err(Error::NotFound);
        };
        assert_eq!(peer, expected);
        let bytes = frame.to_vec()?;
        let forwarded = ResultMessage::decode(&bytes)?;
        assert_eq!(forwarded.key, &query_key);
        assert_eq!(forwarded.payload, ResultMessage::decode(&accepted)?.payload);
        owner.admitted(job, peer)?;
    }
    assert_eq!(
        owner.ingest_peer(sender, &accepted, 101, &mut blocks, &mut entropy),
        Err(Error::Authentication)
    );
    let refreshed = result(&key, 200, false)?;
    assert_ne!(accepted, refreshed);
    owner.ingest_peer(sender, &refreshed, 101, &mut blocks, &mut entropy)?;
    assert!(owner.next_work().is_none());
    let other = result(&EddsaPrivateKey::from_seed([18; 32]), 200, false)?;
    owner.ingest_peer(sender, &other, 102, &mut blocks, &mut entropy)?;
    assert_eq!(owner.snapshot().jobs, 2);
    Ok(())
}

#[cfg(feature = "shared-frame")]
#[test]
fn accepted_result_shares_local_peer_and_cache_backing() -> Result<(), Error> {
    const KEY: u8 = 7;
    const PAYLOAD: &[u8] = &[0x5a; 4096];
    fn subscribe<'id>(
        owner: &mut NetworkOwner<'id>,
        key: &[u8; 64],
        id: ipc::RequestId,
        now: u64,
        blocks: &mut BuiltinBlocks<'_, '_>,
        entropy: &mut FixedEntropy,
    ) -> Result<gnunet_dht::service::ClientId<'id>, Error> {
        let client = owner.connect_client()?;
        let mut wire = [0; ipc::GET_FIXED_LEN];
        ipc::Get {
            options: 0,
            replication: 1,
            block_type: BlockType::TEST.0,
            key,
            id,
            extended_query: &[],
        }
        .encode(&mut wire)?;
        owner.ingest_client(client, &wire, now, blocks, entropy)?;
        Ok(client)
    }

    let key = [KEY; 64];
    let expiration = AbsoluteTime::from_micros(10_000);
    let mut instance = Instance::new();
    let mut owner = NetworkOwner::new(
        LocalOwner::new(
            &mut instance,
            Limits {
                output_bytes: 2 * (ipc::RESULT_FIXED_LEN + PAYLOAD.len()),
                ..Limits::default()
            },
        )?,
        [1; 32],
        NetworkLimits::default(),
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )?;
    let mut blocks = blocks(&[Plugin::Test]);
    let mut entropy = FixedEntropy;
    let sender = owner.connect_peer([2; 32])?;
    let destination = owner.connect_peer([3; 32])?;
    owner.ingest_peer(destination, &get(KEY)?, 1, &mut blocks, &mut entropy)?;
    let ids = [1, 2, 3].map(|byte| ipc::RequestId([byte; 8]));
    let clients = ids.map(|id| subscribe(&mut owner, &key, id, 2, &mut blocks, &mut entropy));
    let [first, second, excess] = clients;
    let subscribed = [first?, second?];
    while let Some(network::Work::Send { job, peer, .. }) = owner.next_work() {
        owner.admitted(job, peer)?;
    }

    let result = ResultMessage {
        block_type: BlockType::TEST.0,
        reserved: 0,
        options: RouteOptions::NONE,
        expiration,
        key: &key,
        truncated_peer: None,
        put_path: Path::empty(),
        get_path: Path::empty(),
        sender_signature: None,
        payload: PAYLOAD,
    };
    let mut wire = vec![0; result.encoded_len()?];
    result.encode(&mut wire)?;
    let before = (owner.snapshot(), owner.local_snapshot());
    assert_eq!(
        owner.ingest_peer(sender, &wire, 3, &mut blocks, &mut entropy),
        Err(Error::Capacity)
    );
    assert_eq!((owner.snapshot(), owner.local_snapshot()), before);
    assert!(owner.take_local_output().is_none());
    owner.disconnect_client(excess?)?;
    assert_eq!(
        owner.ingest_peer(sender, &wire, 3, &mut blocks, &mut entropy)?,
        network::Outcome::Result
    );

    let output = owner.take_local_output().ok_or(Error::NotFound)?;
    assert!(output.clients().eq(subscribed));
    assert_eq!(owner.local_snapshot().cache_records, 1);
    let Some(network::Work::Send {
        job, peer, frame, ..
    }) = owner.next_work()
    else {
        return Err(Error::NotFound);
    };
    let body = frame.slices()[1].as_ptr();
    assert_eq!(peer, destination);
    assert_eq!(frame.to_vec()?, wire);
    owner.admitted(job, peer)?;
    let cache_reader = subscribe(&mut owner, &key, ids[2], 4, &mut blocks, &mut entropy)?;
    let cached = owner.take_local_output().ok_or(Error::NotFound)?;
    let delivery = cached.deliveries().next().ok_or(Error::NotFound)?;
    assert_eq!(delivery.client(), cache_reader);
    assert_eq!(delivery.wire()?.slices()[1].as_ptr(), body);
    owner.close();
    for (delivery, id) in output.deliveries().zip(ids) {
        let [prefix, payload] = delivery.wire()?.slices();
        assert_eq!(payload.as_ptr(), body);
        let actual = [prefix, payload].concat();
        let mut expected = vec![0; ipc::RESULT_FIXED_LEN + PAYLOAD.len()];
        ipc::ResultMessage {
            block_type: BlockType::TEST.0,
            options: 0,
            put_path: Path::empty(),
            get_path: Path::empty(),
            id,
            expiration,
            key: &key,
            truncated_peer: None,
            payload: PAYLOAD,
        }
        .encode(&mut expected)?;
        assert_eq!(actual, expected);
    }
    Ok(())
}

#[test]
fn work_priority_and_expiry_preserve_original_order_after_queue_wrap() -> Result<(), Error> {
    const KEY: u8 = 7;
    let mut instance = Instance::new();
    let mut owner = NetworkOwner::new(
        LocalOwner::new(&mut instance, Limits::default())?,
        [1; 32],
        NetworkLimits {
            output_frames: 4,
            ..NetworkLimits::default()
        },
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )?;
    let mut blocks = blocks(&[Plugin::Test]);
    let mut entropy = FixedEntropy;
    let sender = owner.connect_peer([2; 32])?;
    let destination = owner.connect_peer([3; 32])?;
    let client = owner.connect_client()?;
    for (options, expiration) in [
        (RouteOptions::NONE, 10_000),
        (RouteOptions::RECORD_ROUTE, 5),
        (RouteOptions::NONE, 5),
        (RouteOptions::NONE, 10_000),
    ] {
        let mut frame = [0; ipc::PUT_FIXED_LEN + 1];
        ipc::Put {
            options: u32::from(options.bits()),
            block_type: 65_000,
            expiration: AbsoluteTime::from_micros(expiration),
            replication: 1,
            key: &[9; 64],
            payload: &[9],
        }
        .encode(&mut frame)?;
        owner.ingest_client(client, &frame, 1, &mut blocks, &mut entropy)?;
    }
    let queued: Vec<_> = owner.jobs().collect();
    let [first, signing, expires, last] = queued.as_slice() else {
        return Err(Error::Conflict);
    };
    owner.admitted(first.job, first.peer)?;
    owner.sign_started(signing.job)?;
    owner.ingest_peer(destination, &get(KEY)?, 2, &mut blocks, &mut entropy)?;
    let result = ResultMessage {
        block_type: BlockType::TEST.0,
        reserved: 0,
        options: RouteOptions::NONE,
        expiration: AbsoluteTime::from_micros(10_000),
        key: &[KEY; 64],
        truncated_peer: None,
        put_path: Path::empty(),
        get_path: Path::empty(),
        sender_signature: None,
        payload: &[0x5a; 32],
    };
    let mut wire = vec![0; result.encoded_len()?];
    result.encode(&mut wire)?;
    owner.ingest_peer(sender, &wire, 3, &mut blocks, &mut entropy)?;
    let reply = owner.jobs().next_back().ok_or(Error::NotFound)?;
    assert_eq!(
        owner.jobs().map(|info| info.job).collect::<Vec<_>>(),
        [signing.job, expires.job, last.job, reply.job],
    );
    assert_eq!(owner.snapshot().issued, 1);
    assert_eq!(owner.work().count(), 3);
    assert!(matches!(
        owner.next_work(),
        Some(network::Work::Send { job, kind: network::JobKind::Result, .. }) if job == reply.job
    ));

    owner.tick(5, &mut blocks, &mut entropy)?;
    assert!(!owner.owns_job(expires.job));
    assert_eq!(owner.put_stats().expired, 2);
    assert_eq!(
        owner.jobs().map(|info| info.job).collect::<Vec<_>>(),
        [signing.job, last.job, reply.job],
    );
    assert_eq!(owner.work().count(), 3);
    assert!(
        matches!(owner.next_work(), Some(network::Work::Retire { job, .. }) if job == signing.job)
    );
    owner.retired(signing.job)?;
    owner.admitted(reply.job, reply.peer)?;
    assert_eq!(owner.snapshot().issued, 0);
    assert!(matches!(owner.next_work(), Some(network::Work::Send { job, .. }) if job == last.job));
    Ok(())
}

#[test]
fn forwarded_refresh_keeps_the_imported_nonce_and_prior_result_bits() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = NetworkOwner::new(
        LocalOwner::new(&mut instance, Limits::default())?,
        [1; 32],
        NetworkLimits {
            cache_results: false,
            ..NetworkLimits::default()
        },
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )?;
    let kind = BlockType::TEST;
    let mut blocks = blocks(&[Plugin::Test]);
    blocks.context = Context::new(&[Plugin::Test], NativeEndian::Big);
    let mut entropy = FixedEntropy;
    let source = owner.connect_peer([2; 32])?;
    let neighbor = owner.connect_peer([3; 32])?;
    let key = [7; 64];
    let input_filter = [0x12, 0x34, 0x56, 0x78, 0xff, 0xff, 0xff, 0xff];
    let request = GetMessage {
        block_type: kind.0,
        options: RouteOptions::NONE,
        hop_count: 0,
        desired_replication_level: 1,
        peer_bloom: &[255; 128],
        key: &key,
        result_filter: &input_filter,
        extended_query: &[],
    };
    let mut wire = [0; GET_FIXED_LEN + 8];
    request.encode(&mut wire)?;
    owner.ingest_peer(source, &wire, 1, &mut blocks, &mut entropy)?;
    assert!(owner.next_work().is_none());

    let result = ResultMessage {
        block_type: kind.0,
        reserved: 0,
        options: RouteOptions::NONE,
        expiration: AbsoluteTime::from_micros(10_000),
        key: &key,
        truncated_peer: None,
        put_path: Path::empty(),
        get_path: Path::empty(),
        sender_signature: None,
        payload: &[0x5a; 64],
    };
    let mut reply = vec![0; result.encoded_len()?];
    result.encode(&mut reply)?;
    owner.ingest_peer(neighbor, &reply, 2, &mut blocks, &mut entropy)?;
    let Some(network::Work::Send { job, peer, .. }) = owner.next_work() else {
        return Err(Error::NotReady);
    };
    assert_eq!(peer, source);
    owner.admitted(job, peer)?;

    GetMessage {
        peer_bloom: &[0; 128],
        ..request
    }
    .encode(&mut wire)?;
    owner.ingest_peer(source, &wire, 3, &mut blocks, &mut entropy)?;
    let Some(network::Work::Send { peer, frame, .. }) = owner.next_work() else {
        return Err(Error::NotReady);
    };
    assert_eq!(peer, neighbor);
    let forwarded = GetMessage::decode(frame.slices()[0])?;
    // DHT supplies the complete raw filter length as the configured bit storage size.
    assert_eq!(forwarded.result_filter.len(), 4 + input_filter.len());
    assert_eq!(forwarded.result_filter[..4], input_filter[..4]);
    let mut bits = [0; 8];
    let restored = BloomGroup::new(
        &mut bits,
        kind,
        16,
        Some(forwarded.result_filter),
        0,
        NativeEndian::Big,
    )?;
    assert!(restored.contains(&hash512(result.payload)));
    Ok(())
}

#[test]
fn shared_get_frame_keeps_independent_jobs_and_complete_wire_charges() -> Result<(), Error> {
    let request = GetMessage {
        block_type: 65_000,
        options: RouteOptions::NONE,
        hop_count: 0,
        desired_replication_level: 2,
        peer_bloom: &[0; 128],
        key: &[7; 64],
        result_filter: b"opaque filter",
        extended_query: b"extended query",
    };
    let len = request.encoded_len()?;
    let mut wire = vec![0; len];
    request.encode(&mut wire)?;
    let mut instance = Instance::new();
    let mut owner = NetworkOwner::new(
        LocalOwner::new(&mut instance, Limits::default())?,
        [1; 32],
        NetworkLimits {
            output_frames: 4,
            output_bytes: 2 * len,
            ..NetworkLimits::default()
        },
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )?;
    let mut blocks = blocks(&[]);
    let mut entropy = FixedEntropy;
    let source = owner.connect_peer([2; 32])?;
    owner.connect_peer([3; 32])?;
    owner.connect_peer([4; 32])?;
    let monitor = owner.connect_client()?;
    let mut registration = [0; ipc::MONITOR_LEN];
    ipc::Monitor {
        block_type: request.block_type,
        get: 1,
        get_response: 0,
        put: 0,
        key: Some(request.key),
    }
    .encode(false, &mut registration)?;
    owner.ingest_client(monitor, &registration, 0, &mut blocks, &mut entropy)?;

    for (now, admit) in [(1, true), (2, false)] {
        assert_eq!(
            owner.ingest_peer(source, &wire, now, &mut blocks, &mut entropy)?,
            network::Outcome::OpaqueGet
        );
        assert_eq!(owner.snapshot().bytes, 2 * len);
        assert_eq!(owner.snapshot().jobs, 2);
        assert_eq!(
            owner.ingest_peer(source, &wire, now, &mut blocks, &mut entropy),
            Err(Error::Capacity)
        );
        assert_eq!(owner.snapshot().jobs, 2);
        assert_eq!(owner.snapshot().monitor_fanouts, 1);
        let (first, second, keep, allocation) = {
            let mut jobs = owner.work();
            let Some(network::Work::Send {
                job: first,
                peer: original,
                frame: a,
                ..
            }) = jobs.next()
            else {
                return Err(Error::NotReady);
            };
            let Some(network::Work::Send {
                job: second,
                peer: keep,
                frame: b,
                ..
            }) = jobs.next()
            else {
                return Err(Error::NotReady);
            };
            assert_ne!(first, second);
            assert_ne!(original, keep);
            let [encoded, suffix] = a.wire()?.slices();
            assert!(suffix.is_empty());
            let forwarded = GetMessage::decode(encoded)?;
            assert_eq!(forwarded.key, request.key);
            assert_eq!(forwarded.result_filter, request.result_filter);
            assert_eq!(forwarded.extended_query, request.extended_query);
            assert_eq!(forwarded.hop_count, 1);
            assert_eq!(b.slices()[0].as_ptr(), encoded.as_ptr());
            (first, second, keep, encoded.as_ptr())
        };
        owner.cancel_job(first)?;
        assert_eq!(owner.snapshot().bytes, len);
        assert!(owner.take_ready_monitor().is_none());
        let Some(network::Work::Send {
            job, peer, frame, ..
        }) = owner.next_work()
        else {
            return Err(Error::NotReady);
        };
        assert_eq!((job, peer), (second, keep));
        assert_eq!(frame.slices()[0].as_ptr(), allocation);
        if admit {
            owner.admitted(job, keep)?;
        } else {
            owner.disconnect_peer(keep)?;
        }
        assert_eq!(owner.snapshot().bytes, 0);
        assert!(owner.next_work().is_none());
        let notice = owner.take_ready_monitor().ok_or(Error::NotFound)?;
        assert!(notice.clients().eq([monitor]));
        let notice = ipc::MonitorGet::decode(notice.contiguous().ok_or(Error::NotFound)?)?;
        let flags = RouteOptions::from_bits(notice.options as u16);
        assert_eq!(flags.contains(RouteOptions::LAST_HOP), !admit);
        assert_eq!(notice.key, request.key);
        assert!(owner.take_ready_monitor().is_none());
    }
    Ok(())
}

#[test]
fn terminal_replies_remove_original_matches_without_disturbing_other_routes() -> Result<(), Error> {
    let kind = BlockType::FS_DBLOCK;
    let payload = b"terminal data block";
    let other_payload = b"independent data block";
    let key = hash512(payload);
    let other_key = hash512(other_payload);
    let mut instance = Instance::new();
    let mut owner = NetworkOwner::new(
        LocalOwner::new(&mut instance, Limits::default())?,
        [1; 32],
        NetworkLimits {
            routes: 4,
            cache_results: false,
            ..NetworkLimits::default()
        },
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )?;
    let source = owner.connect_peer([2; 32])?;
    let first = owner.connect_peer([3; 32])?;
    let unrelated = owner.connect_peer([4; 32])?;
    let wildcard = owner.connect_peer([5; 32])?;
    let last = owner.connect_peer([6; 32])?;
    let mut blocks = blocks(&[Plugin::Fs]);
    let mut entropy = FixedEntropy;
    for (peer, requested, key, now) in [
        (first, kind, &key, 1),
        (unrelated, kind, &other_key, 2),
        (wildcard, BlockType::ANY, &key, 3),
        (last, kind, &key, 4),
    ] {
        let get = get_for(requested, key, RouteOptions::NONE)?;
        owner.ingest_peer(peer, &get, now, &mut blocks, &mut entropy)?;
    }
    let encode = |key, payload| {
        let message = ResultMessage {
            block_type: kind.0,
            reserved: 0,
            options: RouteOptions::NONE,
            expiration: AbsoluteTime::from_micros(10_000),
            key,
            truncated_peer: None,
            put_path: Path::empty(),
            get_path: Path::empty(),
            sender_signature: None,
            payload,
        };
        let mut bytes = vec![0; message.encoded_len()?];
        message.encode(&mut bytes)?;
        Ok::<_, Error>(bytes)
    };
    let result = encode(&key, payload)?;
    owner.ingest_peer(source, &result, 5, &mut blocks, &mut entropy)?;
    assert_eq!(owner.snapshot().routes, 2);
    for expected in [first, wildcard, last] {
        let Some(network::Work::Send { job, peer, .. }) = owner.next_work() else {
            return Err(Error::NotFound);
        };
        assert_eq!(peer, expected);
        owner.admitted(job, peer)?;
    }
    assert!(owner.next_work().is_none());

    // Reuse a vacant slot for a new exact route. The surviving wildcard has
    // already seen this block, and the unrelated key keeps its own route.
    let get = get_for(kind, &key, RouteOptions::NONE)?;
    owner.ingest_peer(last, &get, 6, &mut blocks, &mut entropy)?;
    for (wire, expected) in [
        (result, last),
        (encode(&other_key, other_payload)?, unrelated),
    ] {
        owner.ingest_peer(source, &wire, 7, &mut blocks, &mut entropy)?;
        let Some(network::Work::Send { job, peer, .. }) = owner.next_work() else {
            return Err(Error::NotFound);
        };
        assert_eq!(peer, expected);
        assert_eq!(owner.snapshot().jobs, 1);
        owner.admitted(job, peer)?;
    }
    assert_eq!(owner.snapshot().routes, 1);
    Ok(())
}

#[test]
fn reverse_routes_keep_one_payload_with_independent_signing_and_retirement() -> Result<(), Error> {
    const KEY: u8 = 7;
    const PAYLOAD: &[u8] = &[0x5a; 4096];
    const EXPIRY: u64 = 10_000_000;
    let signer = EddsaPrivateKey::from_seed([1; 32]);
    let mut instance = Instance::new();
    let mut owner = NetworkOwner::new(
        LocalOwner::new(&mut instance, Limits::default())?,
        *signer.public_key().as_bytes(),
        NetworkLimits::default(),
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )?;
    let plain = owner.connect_peer([2; 32])?;
    let recorded_identity = [3; 32];
    let recorded = owner.connect_peer(recorded_identity)?;
    let sender = owner.connect_peer([4; 32])?;
    let mut blocks = blocks(&[]);
    for (peer, options) in [
        (plain, RouteOptions::NONE),
        (recorded, RouteOptions::RECORD_ROUTE),
    ] {
        let get = route_get(KEY, options)?;
        owner.ingest_peer(peer, &get, 10, &mut blocks, &mut FixedEntropy)?;
    }
    let result = ResultMessage {
        block_type: 8,
        reserved: 0xa5a5,
        options: RouteOptions::NONE,
        expiration: AbsoluteTime::from_micros(EXPIRY),
        key: &[KEY; 64],
        truncated_peer: None,
        put_path: Path::empty(),
        get_path: Path::empty(),
        sender_signature: None,
        payload: PAYLOAD,
    };
    let mut bytes = vec![0; result.encoded_len()?];
    result.encode(&mut bytes)?;
    assert_eq!(
        owner.ingest_peer(sender, &bytes, 20, &mut blocks, &mut FixedEntropy)?,
        network::Outcome::OpaqueResult
    );
    let signed_job = owner
        .work()
        .find_map(|work| match work {
            network::Work::Sign { job, peer, .. } if peer == recorded => Some(job),
            _ => None,
        })
        .ok_or(Error::NotFound)?;
    let material = owner.signing_material(signed_job)?;
    assert_eq!(
        material,
        path::region(&hash512(PAYLOAD), EXPIRY, &[0; 32], &recorded_identity)
    );
    let signature = signer.sign(path::PURPOSE, &material)?;
    owner.sign_started(signed_job)?;
    owner.signed(signed_job, *signature.as_bytes())?;

    let find = |peer| {
        owner
            .work()
            .find_map(|work| match work {
                network::Work::Send {
                    job,
                    peer: destination,
                    frame,
                    ..
                } if destination == peer => Some((job, frame)),
                _ => None,
            })
            .ok_or(Error::NotFound)
    };
    let (plain_job, plain_frame) = find(plain)?;
    let (_, recorded_frame) = find(recorded)?;
    let body = recorded_frame.slices()[1].as_ptr();
    assert_eq!(plain_frame.slices()[1].as_ptr(), body);
    assert_eq!(plain_frame.to_vec()?, bytes);
    let recorded_bytes = recorded_frame.to_vec()?;
    let signed = ResultMessage::decode(&recorded_bytes)?;
    assert_eq!(signed.reserved, result.reserved);
    assert_eq!(signed.payload, PAYLOAD);
    assert_eq!(signed.sender_signature, Some(signature.as_bytes()));
    assert_eq!(owner.snapshot().bytes, bytes.len() + recorded_bytes.len());

    owner.admitted(plain_job, plain)?;
    let Some(network::Work::Send { frame, .. }) = owner.next_work() else {
        return Err(Error::NotFound);
    };
    assert_eq!(frame.slices()[1].as_ptr(), body);
    assert_eq!(frame.to_vec()?, recorded_bytes);
    owner.disconnect_peer(recorded)?;
    assert_eq!(owner.snapshot().bytes, 0);
    Ok(())
}

#[test]
fn opaque_reverse_replies_are_seen_only_after_peer_and_local_admission() -> Result<(), Error> {
    const KEY: &[u8; 64] = &[7; 64];
    const KIND: BlockType = BlockType(65_000);
    let mut instance = Instance::new();
    let mut owner = NetworkOwner::new(
        LocalOwner::new(
            &mut instance,
            Limits {
                output_frames: 1,
                ..Limits::default()
            },
        )?,
        [1; 32],
        NetworkLimits {
            opaque_seen_hashes: 1,
            ..NetworkLimits::default()
        },
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )?;
    let mut blocks = blocks(&[]);
    let mut entropy = FixedEntropy;
    let client = owner.connect_client()?;
    let mut query = [0; ipc::GET_FIXED_LEN];
    ipc::Get {
        options: 0,
        replication: 1,
        block_type: BlockType::ANY.0,
        key: KEY,
        id: ipc::RequestId([1; 8]),
        extended_query: &[],
    }
    .encode(&mut query)?;
    owner.ingest_client(client, &query, 1, &mut blocks, &mut entropy)?;
    let sender = owner.connect_peer([2; 32])?;
    let exact = owner.connect_peer([3; 32])?;
    let wildcard = owner.connect_peer([4; 32])?;
    for (peer, kind) in [(exact, KIND), (wildcard, BlockType::ANY)] {
        let wire = get_for(kind, KEY, RouteOptions::NONE)?;
        owner.ingest_peer(peer, &wire, 2, &mut blocks, &mut entropy)?;
    }
    let monitor = owner.connect_client()?;
    let mut registration = [0; ipc::MONITOR_LEN];
    ipc::Monitor {
        block_type: KIND.0,
        get: 0,
        get_response: 1,
        put: 0,
        key: Some(KEY),
    }
    .encode(false, &mut registration)?;
    owner.ingest_client(monitor, &registration, 2, &mut blocks, &mut entropy)?;

    let encode = |payload: &[u8]| -> Result<Vec<u8>, Error> {
        let result = ResultMessage {
            block_type: KIND.0,
            reserved: 0,
            options: RouteOptions::NONE,
            expiration: AbsoluteTime::from_micros(100),
            key: KEY,
            truncated_peer: None,
            put_path: Path::empty(),
            get_path: Path::empty(),
            sender_signature: None,
            payload,
        };
        let mut wire = vec![0; result.encoded_len()?];
        result.encode(&mut wire)?;
        Ok(wire)
    };
    let first = encode(b"first")?;
    assert_eq!(
        owner.ingest_peer(sender, &first, 3, &mut blocks, &mut entropy),
        Err(Error::Capacity)
    );
    assert!(owner.next_work().is_none());
    assert!(owner.take_local_output().is_none());

    owner.disconnect_client(monitor)?;
    assert_eq!(
        owner.ingest_peer(sender, &first, 4, &mut blocks, &mut entropy)?,
        network::Outcome::OpaqueResult
    );
    let output = owner.take_local_output().ok_or(Error::NotFound)?;
    assert!(output.clients().eq([client]));
    for expected in [exact, wildcard] {
        let Some(network::Work::Send {
            job, peer, frame, ..
        }) = owner.next_work()
        else {
            return Err(Error::NotFound);
        };
        assert_eq!(peer, expected);
        assert_eq!(frame.to_vec()?, first);
        owner.admitted(job, peer)?;
    }

    let second = encode(b"second")?;
    assert_eq!(
        owner.ingest_peer(sender, &second, 5, &mut blocks, &mut entropy),
        Err(Error::Capacity)
    );
    assert_eq!(
        owner.ingest_peer(sender, &first, 6, &mut blocks, &mut entropy)?,
        network::Outcome::OpaqueResult
    );
    assert!(owner.next_work().is_none());
    assert!(owner.take_local_output().is_none());
    assert_eq!(owner.snapshot().routes, 2);
    Ok(())
}

#[test]
fn tracked_result_preserves_the_put_path_and_appends_the_sender_to_get() -> Result<(), Error> {
    const KEY: u8 = 7;
    const EXPIRY: u64 = 10_000;
    let payload = [0x5a; 4096];
    let hash = hash512(&payload);
    let [putter, returner, sender, receiver, recipient] =
        [1, 2, 3, 4, 5].map(|seed| EddsaPrivateKey::from_seed([seed; 32]));
    let [putter_id, returner_id, sender_id, receiver_id, recipient_id] =
        [&putter, &returner, &sender, &receiver, &recipient]
            .map(|key| *key.public_key().as_bytes());
    let entry = |signer: &EddsaPrivateKey, predecessor, successor| {
        let sig = signer.sign(
            path::PURPOSE,
            &path::region(&hash, EXPIRY, predecessor, successor),
        )?;
        let mut encoded = [0; PATH_ELEMENT_LEN];
        encoded[..64].copy_from_slice(sig.as_bytes());
        encoded[64..].copy_from_slice(signer.public_key().as_bytes());
        Ok::<_, Error>(encoded)
    };
    let put = entry(&putter, &[0; 32], &returner_id)?;
    let get = entry(&returner, &putter_id, &sender_id)?;
    let sender_signature = sender.sign(
        path::PURPOSE,
        &path::region(&hash, EXPIRY, &returner_id, &receiver_id),
    )?;
    let message = ResultMessage {
        block_type: 8,
        reserved: 42,
        options: RouteOptions::RECORD_ROUTE,
        expiration: AbsoluteTime::from_micros(EXPIRY),
        key: &[KEY; 64],
        truncated_peer: None,
        put_path: Path::new(&put)?,
        get_path: Path::new(&get)?,
        sender_signature: Some(sender_signature.as_bytes()),
        payload: &payload,
    };
    let mut input = vec![0; message.encoded_len()?];
    message.encode(&mut input)?;

    let mut instance = Instance::new();
    let mut owner = NetworkOwner::new(
        LocalOwner::new(&mut instance, Limits::default())?,
        receiver_id,
        NetworkLimits::default(),
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )?;
    let source = owner.connect_peer(sender_id)?;
    let destination = owner.connect_peer(recipient_id)?;
    let mut blocks = blocks(&[Plugin::Test]);
    let mut entropy = FixedEntropy;
    owner.ingest_peer(
        destination,
        &route_get(KEY, RouteOptions::RECORD_ROUTE)?,
        1,
        &mut blocks,
        &mut entropy,
    )?;

    *input.last_mut().ok_or(Error::Truncated)? ^= 1;
    assert_eq!(
        owner.ingest_peer(source, &input, 2, &mut blocks, &mut entropy),
        Err(Error::Authentication)
    );
    assert!(owner.next_work().is_none());
    assert_eq!(owner.local_snapshot().cache_records, 0);
    message.encode(&mut input)?;
    assert_eq!(
        owner.ingest_peer(source, &input, 2, &mut blocks, &mut entropy)?,
        network::Outcome::Result
    );
    let Some(network::Work::Sign { job, peer, .. }) = owner.next_work() else {
        return Err(Error::NotFound);
    };
    assert_eq!(peer, destination);
    let material = owner.signing_material(job)?;
    assert_eq!(
        material,
        path::region(&hash, EXPIRY, &sender_id, &recipient_id)
    );
    assert_eq!(owner.admitted(job, peer), Err(Error::Conflict));
    let wrong_recipient = path::region(&hash, EXPIRY, &sender_id, &[0x42; 32]);
    let wrong_signature = receiver.sign(path::PURPOSE, &wrong_recipient)?;
    let signature = receiver.sign(path::PURPOSE, &material)?;
    owner.sign_started(job)?;
    assert_eq!(owner.signing_material(job), Err(Error::Conflict));
    assert_eq!(
        owner.signed(job, *wrong_signature.as_bytes()),
        Err(Error::Authentication)
    );
    assert!(owner.next_work().is_none());
    owner.signed(job, *signature.as_bytes())?;
    let Some(network::Work::Send { frame, .. }) = owner.next_work() else {
        return Err(Error::NotFound);
    };
    let bytes = frame.to_vec()?;
    let forwarded = ResultMessage::decode(&bytes)?;
    assert_eq!(forwarded.reserved, message.reserved);
    assert_eq!(forwarded.put_path.as_bytes(), put);
    assert_eq!(
        forwarded.get_path.as_bytes(),
        [&get[..], sender_signature.as_bytes(), &sender_id].concat()
    );
    assert_eq!(forwarded.payload, payload);
    path::verify_incoming(
        &path::TrackedPath {
            payload: forwarded.payload,
            expiration: forwarded.expiration,
            recorded: path::RecordedPath {
                truncated: forwarded.truncated_peer,
                put: forwarded.put_path,
                get: forwarded.get_path,
            },
            sender_signature: forwarded.sender_signature.ok_or(Error::Authentication)?,
        },
        path::ReceiveContext {
            sender: &receiver_id,
            recipient: &recipient_id,
            now: AbsoluteTime::from_micros(2),
        },
    )
}

#[test]
fn cached_peer_replies_keep_the_shared_payload_after_eviction() -> Result<(), Error> {
    const KEY: u8 = 7;
    const PAYLOAD: &[u8] = &[0x5a; 4096];
    const EXPIRY: u64 = 10_000;
    fn find<'id>(
        owner: &NetworkOwner<'id>,
        peer: network::Peer<'id>,
    ) -> Result<(network::Job<'id>, *const u8, u64), Error> {
        owner
            .work()
            .find_map(|work| match work {
                network::Work::Send {
                    job,
                    peer: destination,
                    frame,
                    until,
                    ..
                } if destination == peer => {
                    let body = frame.slices()[1];
                    assert!(
                        body == PAYLOAD,
                        "queued RESULT must borrow the cached block"
                    );
                    Some((job, body.as_ptr(), until))
                }
                _ => None,
            })
            .ok_or(Error::NotFound)
    }

    let signer = EddsaPrivateKey::from_seed([1; 32]);
    let key = [KEY; 64];
    let mut instance = Instance::new();
    let mut local = LocalOwner::new(
        &mut instance,
        Limits {
            cache_records: 1,
            ..Limits::default()
        },
    )?;
    let client = local.connect()?;
    let mut blocks = blocks(&[Plugin::Test]);
    let mut put = vec![0; ipc::PUT_FIXED_LEN + PAYLOAD.len()];
    ipc::Put {
        block_type: 8,
        options: 0,
        replication: 1,
        expiration: AbsoluteTime::from_micros(EXPIRY),
        key: &key,
        payload: PAYLOAD,
    }
    .encode(&mut put)?;
    assert_eq!(
        local.ingest(client, &put, 0, &mut blocks)?,
        gnunet_dht::service::Outcome::Cached
    );
    let mut owner = NetworkOwner::new(
        local,
        *signer.public_key().as_bytes(),
        NetworkLimits {
            operation_lifetime_micros: 1000,
            ..NetworkLimits::default()
        },
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )?;
    let plain = owner.connect_peer([2; 32])?;
    let recorded_identity = [3; 32];
    let recorded = owner.connect_peer(recorded_identity)?;
    for (peer, options, now) in [
        (plain, RouteOptions::NONE, 10),
        (recorded, RouteOptions::RECORD_ROUTE, 11),
    ] {
        let get = route_get(KEY, options | RouteOptions::DEMULTIPLEX_EVERYWHERE)?;
        owner.ingest_peer(peer, &get, now, &mut blocks, &mut FixedEntropy)?;
    }
    let (recorded_job, recorded_until) = owner
        .work()
        .find_map(|work| match work {
            network::Work::Sign {
                job, peer, until, ..
            } if peer == recorded => Some((job, until)),
            _ => None,
        })
        .ok_or(Error::NotFound)?;
    let material = owner.signing_material(recorded_job)?;
    assert_eq!(recorded_until, 1011);
    assert_eq!(
        material,
        path::region(&hash512(PAYLOAD), EXPIRY, &[0; 32], &recorded_identity)
    );
    let signature = signer.sign(path::PURPOSE, &material)?;
    owner.sign_started(recorded_job)?;
    owner.signed(recorded_job, *signature.as_bytes())?;

    let (plain_job, body, plain_until) = find(&owner, plain)?;
    assert_eq!(plain_until, 1010);
    let (_, recorded_body, _) = find(&owner, recorded)?;
    assert_eq!(body, recorded_body, "both jobs must share the cached bytes");

    // A new value for the same key displaces the only cache row while both
    // original deadlines are still live.
    let replacement = PutMessage {
        block_type: 8,
        options: RouteOptions::DEMULTIPLEX_EVERYWHERE,
        hop_count: 0,
        desired_replication_level: 1,
        expiration: AbsoluteTime::from_micros(EXPIRY + 100),
        peer_bloom: &[255; 128],
        key: &key,
        truncated_peer: None,
        put_path: Path::empty(),
        sender_signature: None,
        payload: b"replacement",
    };
    let mut put = vec![0; replacement.encoded_len()?];
    replacement.encode(&mut put)?;
    assert_eq!(
        owner.ingest_peer(plain, &put, 20, &mut blocks, &mut FixedEntropy)?,
        network::Outcome::Put
    );
    assert_eq!(owner.local_snapshot().cache_records, 1);
    assert_eq!(
        owner.local_snapshot().cache_bytes,
        replacement.payload.len()
    );
    assert_eq!(find(&owner, plain)?, (plain_job, body, plain_until));
    assert_eq!(
        find(&owner, recorded)?,
        (recorded_job, body, recorded_until)
    );

    let mut wire_bytes = 0;
    for work in owner.work() {
        let network::Work::Send { peer, frame, .. } = work else {
            return Err(Error::Conflict);
        };
        let expected = ResultMessage {
            block_type: 8,
            reserved: 0,
            options: if peer == recorded {
                RouteOptions::RECORD_ROUTE
            } else {
                RouteOptions::NONE
            },
            expiration: AbsoluteTime::from_micros(EXPIRY),
            key: &key,
            truncated_peer: None,
            put_path: Path::empty(),
            get_path: Path::empty(),
            sender_signature: (peer == recorded).then_some(signature.as_bytes()),
            payload: PAYLOAD,
        };
        let mut wire = vec![0; expected.encoded_len()?];
        expected.encode(&mut wire)?;
        assert_eq!(frame.to_vec()?, wire);
        wire_bytes += wire.len();
    }
    assert_eq!(owner.snapshot().jobs, 2);
    assert_eq!(owner.snapshot().bytes, wire_bytes);
    owner.admitted(plain_job, plain)?;
    assert_eq!(
        find(&owner, recorded)?,
        (recorded_job, body, recorded_until)
    );
    owner.admitted(recorded_job, recorded)?;
    assert_eq!(owner.snapshot().bytes, 0);
    Ok(())
}
