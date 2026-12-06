//! Original local operations and real BLOCK/cache boundaries.
use gnunet_block::{
    bloom::NativeEndian,
    plugins::{Context, Plugin, Work},
};
use gnunet_dht::service::{BuiltinBlocks, Destination, Instance, Limits, LocalOwner, Output};
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_types::{Error, Rejected};
use gnunet_wire::official::{
    AbsoluteTime, FrameParts,
    dht::{
        RouteOptions,
        ipc::{self, Get, Hashes, Known, Monitor, Put, RequestId},
    },
};

fn wire_bytes(frame: FrameParts<'_>) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; frame.encoded_len()];
    frame.encode(&mut bytes)?;
    Ok(bytes)
}

fn result_bytes(output: &Output<'_>) -> Result<Vec<u8>, Error> {
    let mut replies = output.deliveries();
    let wire = replies.next().ok_or(Error::NotFound)?.wire()?;
    if replies.next().is_some() {
        return Err(Error::Conflict);
    }
    wire_bytes(wire)
}
fn blocks<'a>(hello: &'a mut [u8]) -> BuiltinBlocks<'static, 'a> {
    BuiltinBlocks {
        context: Context::new(&[Plugin::Test], NativeEndian::native()),
        work: Work {
            hello: gnunet_hello::Scratch::Fixed(hello),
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
fn get(key: &[u8; 64], id: u8, kind: u32) -> Result<Vec<u8>, Error> {
    get_with_options(key, id, kind, RouteOptions::NONE)
}

fn get_with_options(
    key: &[u8; 64],
    id: u8,
    kind: u32,
    options: RouteOptions,
) -> Result<Vec<u8>, Error> {
    let mut out = vec![0; 88];
    Get {
        options: u32::from(options.bits()),
        replication: 1,
        block_type: kind,
        key,
        id: RequestId([id; 8]),
        extended_query: &[],
    }
    .encode(&mut out)?;
    Ok(out)
}
fn put(key: &[u8; 64], payload: &[u8], expiration: u64, kind: u32) -> Result<Vec<u8>, Error> {
    let mut out = vec![0; 88 + payload.len()];
    Put {
        block_type: kind,
        options: 0,
        replication: 1,
        expiration: AbsoluteTime::from_micros(expiration),
        key,
        payload,
    }
    .encode(&mut out)?;
    Ok(out)
}
#[test]
fn known_duplicate_hashes_use_one_original_seen_slot() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = LocalOwner::new(
        &mut instance,
        Limits {
            seen_hashes: 1,
            ..Limits::default()
        },
    )?;
    let c = owner.connect()?;
    let key = [1; 64];
    let mut scratch = [];
    let mut b = blocks(&mut scratch);
    owner.ingest(c, &get(&key, 1, 8)?, 0, &mut b)?;
    let hash = gnunet_hash::hash512(b"known");
    let mut hashes = [0; 128];
    hashes[..64].copy_from_slice(&hash);
    hashes[64..].copy_from_slice(&hash);
    let known = Known {
        key: &key,
        id: RequestId([1; 8]),
        hashes: Hashes::new(&hashes)?,
    };
    let mut wire = vec![0; known.encoded_len()?];
    known.encode(&mut wire)?;
    owner.ingest(c, &wire, 0, &mut b)?;
    owner.ingest(c, &put(&key, b"known", 100, 8)?, 0, &mut b)?;
    assert!(owner.take_output().is_none());
    Ok(())
}
#[test]
fn local_put_without_get_does_not_invent_a_get_result_event() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = LocalOwner::new(&mut instance, Limits::default())?;
    let c = owner.connect()?;
    let monitor = owner.connect()?;
    let key = [2; 64];
    let mut scratch = [];
    let mut b = blocks(&mut scratch);
    let mut wire = [0; 80];
    Monitor {
        block_type: 8,
        get: 0,
        get_response: 1,
        put: 1,
        key: None,
    }
    .encode(false, &mut wire)?;
    owner.ingest(monitor, &wire, 0, &mut b)?;
    owner.ingest(c, &put(&key, b"data", 100, 8)?, 0, &mut b)?;
    let output = owner.take_output().ok_or(Error::NotFound)?;
    assert!(output.clients().eq([monitor]));
    assert_eq!(
        &output.contiguous().ok_or(Error::NotFound)?[2..4],
        &151u16.to_be_bytes()
    );
    assert!(owner.take_output().is_none());
    Ok(())
}

#[test]
fn cached_get_queues_its_monitor_before_the_reply_or_neither() -> Result<(), Error> {
    let key = [0x5a; 64];
    let value = b"cached";
    let request = get(&key, 9, 8)?;
    let mut registration = [0; ipc::MONITOR_LEN];
    Monitor {
        block_type: 8,
        get: 1,
        get_response: 0,
        put: 0,
        key: Some(&key),
    }
    .encode(false, &mut registration)?;
    let mut notice = [0; 88];
    ipc::MonitorGet {
        block_type: 8,
        options: 0,
        hop_count: 0,
        replication: 1,
        key: &key,
    }
    .encode(&mut notice)?;
    let batch_bytes = notice.len() + ipc::RESULT_FIXED_LEN + value.len();
    let mut hello = [0; 4];
    ipc::encode_hello(None, true, &mut hello)?;

    // One queued HELLO reply exhausts either the frame budget or the byte budget.
    for (output_frames, output_bytes) in [(2, batch_bytes + hello.len()), (3, batch_bytes)] {
        let mut instance = Instance::new();
        let mut owner = LocalOwner::new(
            &mut instance,
            Limits {
                output_frames,
                output_bytes,
                ..Limits::default()
            },
        )?;
        let client = owner.connect()?;
        let mut scratch = [];
        let mut blocks = blocks(&mut scratch);
        owner.ingest(client, &put(&key, value, 100, 8)?, 0, &mut blocks)?;
        owner.ingest(client, &registration, 0, &mut blocks)?;
        owner.ingest(client, &hello, 0, &mut blocks)?;
        let before = owner.snapshot();
        assert_eq!(
            owner.ingest(client, &request, 0, &mut blocks),
            Err(Error::Capacity)
        );
        assert_eq!(owner.snapshot(), before);
        let pending = owner.take_output().ok_or(Error::NotFound)?;
        assert_eq!(
            ipc::Request::decode(pending.contiguous().ok_or(Error::NotFound)?)?,
            ipc::Request::HelloUrl(None)
        );
        assert!(owner.take_output().is_none());

        owner.ingest(client, &request, 0, &mut blocks)?;
        assert_eq!(owner.snapshot().output_bytes, batch_bytes);
        let observed = owner.take_output().ok_or(Error::NotFound)?;
        assert!(observed.clients().eq([client]));
        assert_eq!(observed.contiguous(), Some(notice.as_slice()));
        let result = owner.take_output().ok_or(Error::NotFound)?;
        assert!(result.clients().eq([client]));
        let bytes = result_bytes(&result)?;
        let reply = ipc::ResultMessage::decode(&bytes)?;
        assert_eq!(reply.id, RequestId([9; 8]));
        assert_eq!(reply.payload, value);
        assert!(owner.take_output().is_none());
    }
    Ok(())
}

#[test]
fn expired_intrinsic_block_is_filtered_without_rejecting_new_query() -> Result<(), Error> {
    let key = EddsaPrivateKey::from_seed([9; 32]);
    let mut dns = [0; 112];
    dns[64..68].copy_from_slice(&48u32.to_be_bytes());
    dns[68..72].copy_from_slice(&11u32.to_be_bytes());
    dns[72..80].copy_from_slice(&10u64.to_be_bytes());
    dns[80..].copy_from_slice(key.public_key().as_bytes());
    let sig = key.sign(11, &dns[64..])?;
    dns[..64].copy_from_slice(sig.as_bytes());
    let mut instance = Instance::new();
    let mut owner = LocalOwner::new(&mut instance, Limits::default())?;
    let c = owner.connect()?;
    let hash = [7; 64];
    let mut scratch = [];
    let mut b = blocks(&mut scratch);
    b.context = Context::new(&[Plugin::Dns], NativeEndian::native());
    owner.ingest(c, &put(&hash, &dns, 100, 10)?, 0, &mut b)?;
    owner.ingest(c, &get(&hash, 2, 10)?, 11, &mut b)?;
    assert_eq!(owner.snapshot().queries, 1);
    assert!(owner.take_output().is_none());
    Ok(())
}

#[test]
fn real_put_get_result_and_publisher_disconnect() -> Result<(), Error> {
    use gnunet_wire::official::dht::ipc::ResultMessage;
    let mut i = Instance::new();
    let mut o = LocalOwner::new(&mut i, Limits::default())?;
    let publisher = o.connect()?;
    let key = [3; 64];
    let mut scratch = [];
    let mut b = blocks(&mut scratch);
    o.ingest(publisher, &put(&key, b"value", 100, 8)?, 0, &mut b)?;
    assert!(o.take_output().is_none());
    o.disconnect(publisher)?;
    let c = o.connect()?;
    o.ingest(c, &get(&key, 9, 8)?, 1, &mut b)?;
    let frame = o.take_output().ok_or(Error::NotFound)?;
    let wire = result_bytes(&frame)?;
    let result = ResultMessage::decode(&wire)?;
    assert!(frame.clients().eq([c]));
    assert_eq!(result.id, RequestId([9; 8]));
    assert_eq!(result.key, &key);
    assert_eq!(result.payload, b"value");
    assert_eq!(o.snapshot().cache_records, 1);
    Ok(())
}
#[test]
fn stop_and_known_are_confined_to_original_client_and_key() -> Result<(), Error> {
    use gnunet_wire::official::dht::ipc::Stop;
    let mut i = Instance::new();
    let mut o = LocalOwner::new(&mut i, Limits::default())?;
    let a = o.connect()?;
    let c = o.connect()?;
    let key = [4; 64];
    let mut scratch = [];
    let mut b = blocks(&mut scratch);
    o.ingest(a, &get(&key, 1, 8)?, 0, &mut b)?;
    o.ingest(c, &get(&key, 1, 8)?, 0, &mut b)?;
    let h = gnunet_hash::hash512(b"first");
    let known = Known {
        key: &key,
        id: RequestId([1; 8]),
        hashes: Hashes::new(&h)?,
    };
    let mut wire = vec![0; 144];
    known.encode(&mut wire)?;
    o.ingest(a, &wire, 0, &mut b)?;
    o.ingest(c, &put(&key, b"first", 100, 8)?, 0, &mut b)?;
    assert!(o.take_output().ok_or(Error::NotFound)?.clients().eq([c]));
    assert!(o.take_output().is_none());
    let mut wire = [0; 80];
    Stop {
        id: RequestId([1; 8]),
        key: &key,
    }
    .encode(&mut wire)?;
    o.ingest(a, &wire, 0, &mut b)?;
    assert_eq!(o.snapshot().queries, 1);
    o.ingest(c, &put(&key, b"second", 100, 8)?, 0, &mut b)?;
    assert!(o.take_output().ok_or(Error::NotFound)?.clients().eq([c]));
    assert!(o.take_output().is_none());
    Ok(())
}
#[test]
fn reconnect_and_transferred_output_do_not_acquire_new_mq_authority() -> Result<(), Error> {
    let mut i = Instance::new();
    let mut o = LocalOwner::new(&mut i, Limits::default())?;
    let old = o.connect()?;
    let key = [5; 64];
    let mut scratch = [];
    let mut b = blocks(&mut scratch);
    o.ingest(old, &put(&key, b"x", 100, 8)?, 0, &mut b)?;
    o.ingest(old, &get(&key, 1, 8)?, 0, &mut b)?;
    let output = o.take_output().ok_or(Error::NotFound)?;
    o.disconnect(old)?;
    let new = o.connect()?;
    assert_ne!(old, new);
    assert!(output.clients().eq([old]));
    let before = o.snapshot();
    assert_eq!(
        o.ingest(old, &get(&key, 1, 8)?, 0, &mut b),
        Err(Error::Stale)
    );
    assert_eq!(o.snapshot(), before);
    o.ingest(new, &get(&key, 1, 8)?, 0, &mut b)?;
    assert!(o.take_output().ok_or(Error::NotFound)?.clients().eq([new]));
    Ok(())
}
#[test]
fn foreign_brand_cannot_modify_an_owner() -> Result<(), Error> {
    let mut a = Instance::new();
    let mut c = Instance::new();
    let mut x = LocalOwner::new(&mut a, Limits::default())?;
    let mut y = LocalOwner::new(&mut c, Limits::default())?;
    let foreign = x.connect()?;
    let local = y.connect()?;
    assert_eq!(foreign.diagnostic(), local.diagnostic());
    let mut scratch = [];
    let mut b = blocks(&mut scratch);
    let before = y.snapshot();
    assert_eq!(
        y.ingest(foreign, &get(&[0; 64], 1, 8)?, 0, &mut b),
        Err(Error::InvalidInput)
    );
    assert_eq!(y.snapshot(), before);
    Ok(())
}
#[test]
fn atomic_fanout_capacity_does_not_partially_publish_or_mark_seen() -> Result<(), Error> {
    let key = [6; 64];
    let payload = [0x19; 4096];
    let request = put(&key, &payload, 100, 8)?;
    let frame_len = ipc::RESULT_FIXED_LEN + payload.len();
    for limits in [
        Limits {
            output_frames: 1,
            ..Limits::default()
        },
        Limits {
            output_bytes: 2 * frame_len - 1,
            ..Limits::default()
        },
    ] {
        let mut i = Instance::new();
        let mut o = LocalOwner::new(&mut i, limits)?;
        let a = o.connect()?;
        let c = o.connect()?;
        let mut scratch = [];
        let mut b = blocks(&mut scratch);
        o.ingest(a, &get(&key, 1, 8)?, 0, &mut b)?;
        o.ingest(c, &get(&key, 2, 8)?, 0, &mut b)?;
        let before = o.snapshot();
        assert_eq!(o.ingest(a, &request, 0, &mut b), Err(Error::Capacity));
        assert_eq!(o.snapshot(), before);
        assert!(o.take_output().is_none());
        o.disconnect(c)?;
        o.ingest(a, &request, 0, &mut b)?;
        assert_eq!(o.snapshot().cache_records, 1);
        assert!(o.take_output().ok_or(Error::NotFound)?.clients().eq([a]));
    }
    Ok(())
}
#[test]
fn duplicate_get_is_idempotent_but_conflicting_replacement_is_refused() -> Result<(), Error> {
    use gnunet_dht::service::Outcome;
    let mut i = Instance::new();
    let mut o = LocalOwner::new(&mut i, Limits::default())?;
    let c = o.connect()?;
    let key = [7; 64];
    let mut scratch = [];
    let mut b = blocks(&mut scratch);
    let wire = get(&key, 1, 8)?;
    let Outcome::Get(token) = o.ingest(c, &wire, 0, &mut b)? else {
        return Err(Error::InvalidInput);
    };
    assert_eq!(o.ingest(c, &wire, 0, &mut b)?, Outcome::Duplicate(token));
    let mut changed = wire;
    changed[11] = 2;
    assert_eq!(o.ingest(c, &changed, 0, &mut b), Err(Error::Conflict));
    assert_eq!(o.snapshot().queries, 1);
    Ok(())
}
#[test]
fn duplicate_cache_expiry_is_maximum_and_time_does_not_resurrect_evicted_data() -> Result<(), Error>
{
    use gnunet_wire::official::dht::ipc::ResultMessage;
    let mut i = Instance::new();
    let mut o = LocalOwner::new(&mut i, Limits::default())?;
    let c = o.connect()?;
    let key = [8; 64];
    let mut scratch = [];
    let mut b = blocks(&mut scratch);
    o.ingest(c, &put(&key, b"x", 100, 8)?, 0, &mut b)?;
    o.ingest(c, &put(&key, b"x", 50, 8)?, 0, &mut b)?;
    assert_eq!(o.snapshot().cache_records, 1);
    o.ingest(c, &get(&key, 1, 8)?, 100, &mut b)?;
    let f = o.take_output().ok_or(Error::NotFound)?;
    assert_eq!(
        ResultMessage::decode(&result_bytes(&f)?)?
            .expiration
            .as_micros(),
        100
    );
    o.tick(101)?;
    assert_eq!(o.snapshot().cache_records, 0);
    o.tick(99)?;
    o.ingest(c, &get(&key, 2, 8)?, 99, &mut b)?;
    assert!(o.take_output().is_none());
    Ok(())
}

#[test]
fn cache_pressure_evicts_old_values_and_oversized_put_still_completes_live_get() -> Result<(), Error>
{
    use gnunet_dht::service::Outcome;
    use gnunet_wire::official::dht::ipc::ResultMessage;

    let mut instance = Instance::new();
    let mut owner = LocalOwner::new(
        &mut instance,
        Limits {
            cache_records: 2,
            cache_bytes: 8,
            ..Limits::default()
        },
    )?;
    let client = owner.connect()?;
    let key = [8; 64];
    let mut scratch = [];
    let mut blocks = blocks(&mut scratch);
    let values: [(&[u8], u64); 3] = [(b"old0", 100), (b"old1", 120), (b"new", 150)];
    for (data, expiry) in values {
        assert_eq!(
            owner.ingest(client, &put(&key, data, expiry, 8)?, 1, &mut blocks)?,
            Outcome::Cached
        );
    }
    assert_eq!(owner.snapshot().cache_records, 2);
    assert_eq!(owner.snapshot().cache_bytes, 7);
    owner.ingest(client, &get(&key, 1, 8)?, 1, &mut blocks)?;
    let first = owner.take_output().ok_or(Error::NotFound)?;
    let second = owner.take_output().ok_or(Error::NotFound)?;
    assert_eq!(
        ResultMessage::decode(&result_bytes(&first)?)?.payload,
        b"new"
    );
    assert_eq!(
        ResultMessage::decode(&result_bytes(&second)?)?.payload,
        b"old1"
    );
    assert!(owner.take_output().is_none());

    let other = [9; 64];
    owner.ingest(client, &get(&other, 2, 8)?, 1, &mut blocks)?;
    assert_eq!(
        owner.ingest(client, &put(&other, b"oversized", 160, 8)?, 1, &mut blocks)?,
        Outcome::UncachedPut
    );
    let delivered = owner.take_output().ok_or(Error::NotFound)?;
    assert_eq!(
        ResultMessage::decode(&result_bytes(&delivered)?)?.payload,
        b"oversized"
    );
    assert_eq!(owner.snapshot().cache_records, 2);
    assert_eq!(owner.snapshot().cache_bytes, 7);
    Ok(())
}
#[test]
fn opaque_unknown_traffic_is_distinct_from_validated_cache_and_installed_invalid_data()
-> Result<(), Error> {
    let mut i = Instance::new();
    let mut o = LocalOwner::new(&mut i, Limits::default())?;
    let c = o.connect()?;
    let mut scratch = [];
    let mut b = blocks(&mut scratch);
    let before = o.snapshot();
    assert_eq!(
        o.ingest(c, &put(&[0; 64], b"x", 100, 9999)?, 0, &mut b),
        Ok(gnunet_dht::service::Outcome::OpaquePut)
    );
    // Missing validation support permits an opaque transport intent, never a
    // trusted cache entry or an invented local GET result.
    assert_eq!(o.snapshot(), before);
    assert!(o.take_output().is_none());
    assert_eq!(
        gnunet_dht::service::Blocks::query(&mut b, 9999, &[0; 64], &[]),
        Err(Error::Unsupported)
    );
    assert!(matches!(
        o.ingest(c, &get(&[0; 64], 71, 9999)?, 0, &mut b)?,
        gnunet_dht::service::Outcome::Get(_)
    ));
    assert_eq!(o.snapshot().queries, before.queries + 1);
    assert_eq!(o.snapshot().cache_records, before.cache_records);
    assert!(o.take_output().is_none());
    let before_invalid = o.snapshot();
    b.context = Context::new(&[Plugin::Fs], NativeEndian::native());
    assert_eq!(
        o.ingest(c, &put(&[0; 64], b"x", 100, 1)?, 0, &mut b),
        Err(Error::Authentication)
    );
    assert_eq!(o.snapshot(), before_invalid);
    Ok(())
}
#[test]
fn concrete_last_and_any_query_have_different_lifetimes() -> Result<(), Error> {
    use gnunet_wire::official::dht::ipc::ResultMessage;
    let mut i = Instance::new();
    let mut o = LocalOwner::new(&mut i, Limits::default())?;
    let c = o.connect()?;
    let mut scratch = [];
    let mut b = blocks(&mut scratch);
    b.context = Context::new(&[Plugin::Fs, Plugin::Test], NativeEndian::native());
    let key = gnunet_hash::hash512(b"fs");
    o.ingest(c, &put(&key, b"fs", 100, 1)?, 0, &mut b)?;
    o.ingest(c, &put(&key, b"test", 100, 8)?, 0, &mut b)?;
    o.ingest(c, &get(&key, 1, 0)?, 0, &mut b)?;
    let mut types = Vec::new();
    while let Some(f) = o.take_output() {
        types.push(ResultMessage::decode(&result_bytes(&f)?)?.block_type);
    }
    types.sort_unstable();
    assert_eq!(types, vec![1, 8]);
    assert_eq!(o.snapshot().queries, 1);
    o.ingest(c, &get(&key, 2, 1)?, 0, &mut b)?;
    assert_eq!(o.snapshot().queries, 1);
    assert_eq!(
        ResultMessage::decode(&result_bytes(&o.take_output().ok_or(Error::NotFound)?)?)?.block_type,
        1
    );
    Ok(())
}
#[test]
fn approximate_client_get_only_uses_exact_local_blocks() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = LocalOwner::new(&mut instance, Limits::default())?;
    let client = owner.connect()?;
    let publisher = owner.connect()?;
    let mut scratch = [];
    let mut registry = blocks(&mut scratch);
    let key = [0; 64];
    let mut nearby = key;
    nearby[63] = 1;
    owner.ingest(
        publisher,
        &put(&nearby, b"cached nearby", 100, 8)?,
        0,
        &mut registry,
    )?;
    let options = RouteOptions::FIND_APPROXIMATE;
    owner.ingest(
        client,
        &get_with_options(&key, 1, 8, options)?,
        0,
        &mut registry,
    )?;
    assert!(owner.take_output().is_none());
    assert_eq!(owner.snapshot().queries, 1);

    owner.ingest(
        publisher,
        &put(&nearby, b"new nearby", 100, 8)?,
        1,
        &mut registry,
    )?;
    assert!(owner.take_output().is_none());
    owner.ingest(publisher, &put(&key, b"exact", 100, 8)?, 1, &mut registry)?;
    let output = owner.take_output().ok_or(Error::NotFound)?;
    let wire = result_bytes(&output)?;
    let result = ipc::ResultMessage::decode(&wire)?;
    assert_eq!(
        (result.key, result.id, result.payload),
        (&key, RequestId([1; 8]), b"exact".as_slice())
    );
    assert!(owner.take_output().is_none());

    owner.ingest(
        client,
        &get_with_options(&key, 2, 8, options)?,
        2,
        &mut registry,
    )?;
    let output = owner.take_output().ok_or(Error::NotFound)?;
    let wire = result_bytes(&output)?;
    let result = ipc::ResultMessage::decode(&wire)?;
    assert_eq!(
        (result.key, result.id, result.payload),
        (&key, RequestId([2; 8]), b"exact".as_slice())
    );
    assert!(owner.take_output().is_none());
    Ok(())
}
#[test]
fn duplicate_monitors_notify_once_and_stop_removes_one_exact_registration() -> Result<(), Error> {
    let mut i = Instance::new();
    let mut o = LocalOwner::new(&mut i, Limits::default())?;
    let c = o.connect()?;
    let m = o.connect()?;
    let key = [0; 64];
    let mut scratch = [];
    let mut b = blocks(&mut scratch);
    let monitor = Monitor {
        block_type: 8,
        get: 0,
        get_response: 0,
        put: 1,
        key: Some(&key),
    };
    let mut wire = [0; 80];
    monitor.encode(false, &mut wire)?;
    o.ingest(m, &wire, 0, &mut b)?;
    o.ingest(m, &wire, 0, &mut b)?;
    o.ingest(c, &put(&[1; 64], b"no", 100, 8)?, 0, &mut b)?;
    assert!(o.take_output().is_none());
    o.ingest(c, &put(&key, b"yes", 100, 8)?, 0, &mut b)?;
    assert!(o.take_output().ok_or(Error::NotFound)?.clients().eq([m]));
    assert!(o.take_output().is_none());
    monitor.encode(true, &mut wire)?;
    o.ingest(m, &wire, 0, &mut b)?;
    assert_eq!(o.snapshot().monitors, 1);
    o.ingest(c, &put(&key, b"second", 100, 8)?, 0, &mut b)?;
    assert!(o.take_output().ok_or(Error::NotFound)?.clients().eq([m]));
    assert!(o.take_output().is_none());
    Ok(())
}

#[test]
fn monitor_batch_keeps_recipient_credit_and_prunes_stopped_registrations() -> Result<(), Error> {
    let key = [0x56; 64];
    let data = vec![0x7f; 32 * 1024];
    let request = put(&key, &data, 100, 8)?;
    let expected = gnunet_wire::official::dht::ipc::MonitorPut {
        options: 0,
        block_type: 8,
        hop_count: 0,
        replication: 1,
        expiration: AbsoluteTime::from_micros(100),
        key: &key,
        truncated_peer: None,
        put_path: gnunet_wire::official::dht::Path::empty(),
        payload: &data,
    };
    let byte_count = expected.encoded_len()?;
    let mut i = Instance::new();
    let mut o = LocalOwner::new(
        &mut i,
        Limits {
            output_frames: 3,
            output_bytes: byte_count * 3 - 1,
            ..Limits::default()
        },
    )?;
    let publisher = o.connect()?;
    let a = o.connect()?;
    let b = o.connect()?;
    let c = o.connect()?;
    let monitor = Monitor {
        block_type: 8,
        get: 0,
        get_response: 0,
        put: 1,
        key: Some(&key),
    };
    let mut start = [0; 80];
    let mut stop = [0; 80];
    monitor.encode(false, &mut start)?;
    monitor.encode(true, &mut stop)?;
    let mut scratch = [];
    let mut registry = blocks(&mut scratch);
    for client in [a, b, a, c] {
        o.ingest(client, &start, 0, &mut registry)?;
    }
    let before = o.snapshot();
    assert_eq!(
        o.ingest(publisher, &request, 0, &mut registry),
        Err(Error::Capacity)
    );
    assert_eq!(o.snapshot(), before);
    assert!(o.take_output().is_none());

    o.ingest(c, &stop, 0, &mut registry)?;
    o.ingest(publisher, &request, 0, &mut registry)?;
    assert_eq!(o.snapshot().output_frames, 2);
    assert_eq!(o.snapshot().output_bytes, byte_count * 2);
    o.ingest(a, &stop, 0, &mut registry)?;
    assert_eq!(o.snapshot().output_frames, 2);
    o.ingest(a, &stop, 0, &mut registry)?;
    o.ingest(a, &start, 0, &mut registry)?;
    assert_eq!(o.snapshot().output_frames, 1);
    assert_eq!(o.snapshot().output_bytes, byte_count);
    let output = o.take_output().ok_or(Error::NotFound)?;
    assert!(output.clients().eq([b]));
    let mut encoded = vec![0; byte_count];
    expected.encode(&mut encoded)?;
    assert_eq!(output.contiguous(), Some(encoded.as_slice()));
    assert!(o.take_output().is_none());
    Ok(())
}
#[test]
fn real_hello_scratch_resource_failure_is_not_invalid_data_or_success() -> Result<(), Error> {
    use gnunet_block::BlockType;
    let hello = include_bytes!("../../gnunet-hello/tests/fixtures/normal.block");
    let mut scratch = [0; 1024];
    let mut b = blocks(&mut scratch);
    b.context = Context::new(&[Plugin::Dht], NativeEndian::native());
    let mut clock = || 0;
    let key = b
        .context
        .get_key(BlockType::DHT_HELLO, hello, &mut b.work, &mut clock)?
        .key
        .ok_or(Error::InvalidInput)?;
    let mut i = Instance::new();
    let mut o = LocalOwner::new(&mut i, Limits::default())?;
    let c = o.connect()?;
    o.ingest(c, &put(&key, hello, 100, 13)?, 0, &mut b)?;
    b.work.hello = gnunet_hello::Scratch::Fixed(&mut []);
    let before = o.snapshot();
    assert_eq!(
        o.ingest(c, &get(&key, 1, 13)?, 0, &mut b),
        Err(Error::Capacity)
    );
    assert_eq!(o.snapshot(), before);
    assert!(o.take_output().is_none());
    Ok(())
}
#[test]
fn close_releases_only_memory_and_refuses_reused_capabilities() -> Result<(), Error> {
    let mut i = Instance::new();
    let mut o = LocalOwner::new(&mut i, Limits::default())?;
    let c = o.connect()?;
    let mut scratch = [];
    let mut b = blocks(&mut scratch);
    o.ingest(c, &put(&[0; 64], b"x", 100, 8)?, 0, &mut b)?;
    o.close();
    let s = o.snapshot();
    assert!(s.closed);
    assert_eq!(
        (
            s.clients,
            s.queries,
            s.cache_records,
            s.cache_bytes,
            s.output_frames,
            s.output_bytes
        ),
        (0, 0, 0, 0, 0, 0)
    );
    assert_eq!(o.connect(), Err(Error::Closed));
    assert_eq!(
        o.ingest(c, &get(&[0; 64], 1, 8)?, 0, &mut b),
        Err(Error::Closed)
    );
    Ok(())
}
#[test]
fn result_larger_than_wire_limit_cannot_partially_commit_query_or_other_frames() -> Result<(), Error>
{
    let mut i = Instance::new();
    let mut o = LocalOwner::new(&mut i, Limits::default())?;
    let c = o.connect()?;
    let key = [11; 64];
    let payload = vec![0; 65440];
    let mut scratch = [];
    let mut b = blocks(&mut scratch);
    o.ingest(c, &put(&key, &payload, 100, 8)?, 0, &mut b)?;
    let before = o.snapshot();
    assert_eq!(
        o.ingest(c, &get(&key, 1, 8)?, 0, &mut b),
        Err(Error::TooLarge)
    );
    assert_eq!(o.snapshot(), before);
    assert!(o.take_output().is_none());
    Ok(())
}

#[test]
fn local_put_cannot_invent_a_truncated_route_predecessor() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut o = LocalOwner::new(&mut instance, Limits::default())?;
    let c = o.connect()?;
    let mut work = [0; 1024];
    let mut b = blocks(&mut work);
    let mut frame = put(&[1; 64], b"payload", 100, 8)?;
    frame[8..12].copy_from_slice(&8u32.to_be_bytes());
    let before = o.snapshot();
    assert_eq!(o.ingest(c, &frame, 0, &mut b), Err(Error::Unsupported));
    assert_eq!(o.snapshot(), before);
    Ok(())
}

#[test]
fn zero_opaque_correlation_gets_original_cached_result() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = LocalOwner::new(&mut instance, Limits::default())?;
    let publisher = owner.connect()?;
    let subscriber = owner.connect()?;
    let key = [0x41; 64];
    let mut scratch = [];
    let mut b = blocks(&mut scratch);
    owner.ingest(publisher, &put(&key, b"cached-zero-id", 100, 8)?, 0, &mut b)?;
    owner.ingest(subscriber, &get(&key, 0, 8)?, 0, &mut b)?;
    let output = owner.take_output();
    assert!(
        output.is_some(),
        "accepted zero opaque GET ID must receive its cached result"
    );
    let output = output.ok_or(Error::NotFound)?;
    assert!(output.clients().eq([subscriber]));
    let wire = result_bytes(&output)?;
    let result = ipc::ResultMessage::decode(&wire)?;
    assert_eq!(result.id, RequestId([0; 8]));
    assert_eq!(result.key, &key);
    assert_eq!(result.payload, b"cached-zero-id");
    assert!(owner.take_output().is_none());
    Ok(())
}

#[cfg(feature = "shared-frame")]
#[test]
fn cache_hits_share_payload_and_keep_wire_credit_until_handoff() -> Result<(), Error> {
    let mut instance = Instance::new();
    let payload = vec![0x6b; 32 * 1024];
    let len = ipc::RESULT_FIXED_LEN + payload.len();
    let mut owner = LocalOwner::new(
        &mut instance,
        Limits {
            output_bytes: 2 * len,
            ..Limits::default()
        },
    )?;
    let publisher = owner.connect()?;
    let first = owner.connect()?;
    let canceled = owner.connect()?;
    let last = owner.connect()?;
    let key = [0x61; 64];
    let mut scratch = [];
    let mut registry = blocks(&mut scratch);

    owner.ingest(publisher, &put(&key, &payload, 50, 8)?, 10, &mut registry)?;
    owner.ingest(first, &get(&key, 0, 8)?, 10, &mut registry)?;
    owner.ingest(canceled, &get(&key, 1, 8)?, 10, &mut registry)?;
    assert_eq!(owner.snapshot().output_bytes, 2 * len);
    assert_eq!(
        owner.ingest(last, &get(&key, 2, 8)?, 10, &mut registry),
        Err(Error::Capacity),
    );

    let mut stop = [0; ipc::CONTROL_FIXED_LEN];
    ipc::Stop {
        key: &key,
        id: RequestId([1; 8]),
    }
    .encode(&mut stop)?;
    owner.ingest(canceled, &stop, 10, &mut registry)?;
    assert_eq!(owner.snapshot().output_bytes, len);
    owner.ingest(last, &get(&key, 2, 8)?, 10, &mut registry)?;
    let first_reply = owner.take_output().ok_or(Error::NotFound)?;
    assert_eq!(owner.snapshot().output_bytes, len);
    owner.tick(51)?;
    assert_eq!(owner.snapshot().cache_bytes, 0);
    let last_reply = owner.take_output().ok_or(Error::NotFound)?;
    assert!(owner.take_output().is_none());

    let first_wire = first_reply
        .deliveries()
        .next()
        .ok_or(Error::NotFound)?
        .wire()?;
    let last_wire = last_reply
        .deliveries()
        .next()
        .ok_or(Error::NotFound)?
        .wire()?;
    let [_, first_body] = first_wire.slices();
    let [_, last_body] = last_wire.slices();
    assert_eq!(first_body.as_ptr(), last_body.as_ptr());
    assert_eq!(first_body, payload);
    for (client, id, reply) in [(first, 0, first_reply), (last, 2, last_reply)] {
        assert!(reply.clients().eq([client]));
        let wire = result_bytes(&reply)?;
        let decoded = ipc::ResultMessage::decode(&wire)?;
        assert_eq!(decoded.id, RequestId([id; 8]));
        assert_eq!(decoded.payload, payload);
    }
    Ok(())
}

#[test]
fn shared_results_keep_original_order_wire_ids_and_cancellation_credit() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = LocalOwner::new(&mut instance, Limits::default())?;
    let a = owner.connect()?;
    let b_client = owner.connect()?;
    let retired = owner.connect()?;
    let publisher = owner.connect()?;
    let key = [0x42; 64];
    let mut scratch = [];
    let mut b = blocks(&mut scratch);
    let clients = [(a, 0), (b_client, 0), (a, 3), (retired, 7)];
    for (client, id) in clients {
        owner.ingest(client, &get(&key, id, 8)?, 0, &mut b)?;
    }
    let first = [0x95; 4096];
    let second = [0x96; 4096];
    let frame_len = ipc::RESULT_FIXED_LEN + first.len();
    owner.ingest(publisher, &put(&key, &first, 100, 8)?, 0, &mut b)?;
    assert_eq!(owner.snapshot().output_frames, clients.len());
    assert_eq!(owner.snapshot().output_bytes, clients.len() * frame_len);
    let output = owner.take_output().ok_or(Error::NotFound)?;
    assert!(output.contiguous().is_none());
    let mut replies = output.deliveries();
    let body = output
        .deliveries()
        .next()
        .ok_or(Error::NotFound)?
        .wire()?
        .slices()[1];
    for (client, id) in clients {
        let reply = replies.next().ok_or(Error::NotFound)?;
        assert_eq!(reply.client(), client);
        let wire = reply.wire()?;
        assert_eq!(wire.slices()[1].as_ptr(), body.as_ptr());
        let wire = wire_bytes(wire)?;
        let result = ipc::ResultMessage::decode(&wire)?;
        assert_eq!(result.key, &key);
        assert_eq!(result.id, RequestId([id; 8]));
        assert_eq!(result.payload, first);
    }
    assert!(replies.next().is_none());
    assert!(owner.take_output().is_none());
    assert_eq!(owner.snapshot().output_bytes, 0);

    owner.ingest(publisher, &put(&key, &second, 100, 8)?, 0, &mut b)?;
    let mut stop = [0; ipc::CONTROL_FIXED_LEN];
    ipc::Stop {
        key: &key,
        id: RequestId([0; 8]),
    }
    .encode(&mut stop)?;
    owner.ingest(a, &stop, 0, &mut b)?;
    assert_eq!(owner.snapshot().output_frames, 3);
    assert_eq!(owner.snapshot().output_bytes, 3 * frame_len);
    owner.disconnect(retired)?;
    assert_eq!(owner.snapshot().output_frames, 2);
    assert_eq!(owner.snapshot().output_bytes, 2 * frame_len);
    let output = owner.take_output().ok_or(Error::NotFound)?;
    let mut replies = output.deliveries();
    for (client, id) in [(b_client, 0), (a, 3)] {
        let reply = replies.next().ok_or(Error::NotFound)?;
        assert_eq!(reply.client(), client);
        let wire = wire_bytes(reply.wire()?)?;
        let result = ipc::ResultMessage::decode(&wire)?;
        assert_eq!(result.id, RequestId([id; 8]));
        assert_eq!(result.payload, second);
    }
    assert!(replies.next().is_none());
    assert!(owner.take_output().is_none());
    assert_eq!(owner.snapshot().output_bytes, 0);
    Ok(())
}

#[test]
fn put_replies_and_monitor_notice_share_one_block_and_cancel_independently() -> Result<(), Error> {
    let key = [0x29; 64];
    let first = [0x41; 4096];
    let notice = ipc::MonitorPut {
        options: 0,
        block_type: 8,
        hop_count: 0,
        replication: 1,
        expiration: AbsoluteTime::from_micros(100),
        key: &key,
        truncated_peer: None,
        put_path: gnunet_wire::official::dht::Path::empty(),
        payload: &first,
    };
    let reply_len = ipc::RESULT_FIXED_LEN + first.len();
    let notice_len = notice.encoded_len()?;
    let mut instance = Instance::new();
    let mut owner = LocalOwner::new(
        &mut instance,
        Limits {
            output_bytes: 2 * (reply_len + notice_len) - 1,
            ..Limits::default()
        },
    )?;
    let publisher = owner.connect()?;
    let both = owner.connect()?;
    let query = owner.connect()?;
    let extra_monitor = owner.connect()?;
    let mut scratch = [];
    let mut blocks = blocks(&mut scratch);
    for (client, id) in [(both, 1), (query, 2)] {
        owner.ingest(client, &get(&key, id, 8)?, 0, &mut blocks)?;
    }
    let monitor = Monitor {
        block_type: 8,
        get: 0,
        get_response: 0,
        put: 1,
        key: Some(&key),
    };
    let mut start = [0; ipc::CONTROL_FIXED_LEN];
    let mut stop_monitor = [0; ipc::CONTROL_FIXED_LEN];
    monitor.encode(false, &mut start)?;
    monitor.encode(true, &mut stop_monitor)?;
    for client in [both, extra_monitor] {
        owner.ingest(client, &start, 0, &mut blocks)?;
    }

    let request = put(&key, &first, 100, 8)?;
    let before = owner.snapshot();
    assert_eq!(
        owner.ingest(publisher, &request, 0, &mut blocks),
        Err(Error::Capacity)
    );
    assert_eq!(owner.snapshot(), before);
    assert!(owner.take_output().is_none());

    owner.ingest(extra_monitor, &stop_monitor, 0, &mut blocks)?;
    owner.ingest(publisher, &request, 0, &mut blocks)?;
    assert_eq!(owner.snapshot().output_frames, 3);
    assert_eq!(owner.snapshot().output_bytes, 2 * reply_len + notice_len);
    let output = owner.take_output().ok_or(Error::NotFound)?;
    assert!(output.clients().eq([both, query, both]));
    let mut deliveries = output.deliveries();
    let mut expected_notice = vec![0; notice_len];
    notice.encode(&mut expected_notice)?;
    let mut allocation = None;
    for id in [1, 2] {
        let wire = deliveries.next().ok_or(Error::NotFound)?.wire()?;
        let ptr = wire.slices()[1].as_ptr();
        assert_eq!(*allocation.get_or_insert(ptr), ptr);
        let bytes = wire_bytes(wire)?;
        let reply = ipc::ResultMessage::decode(&bytes)?;
        assert_eq!(reply.id, RequestId([id; 8]));
        assert_eq!(reply.payload, first);
    }
    let wire = deliveries.next().ok_or(Error::NotFound)?.wire()?;
    assert_eq!(Some(wire.slices()[1].as_ptr()), allocation);
    assert_eq!(wire_bytes(wire)?, expected_notice);
    assert!(deliveries.next().is_none());
    drop(deliveries);

    let (destination, body) = output.into_parts();
    let Destination::Block(mut recipients) = destination else {
        return Err(Error::InvalidInput);
    };
    recipients.advance();
    recipients.advance();
    let prefix_address = recipients.front().ok_or(Error::NotFound)?.prefix().as_ptr();
    let refused = recipients.try_admit_prefix(|prefix, remaining| {
        assert!(remaining.is_empty());
        assert_eq!(prefix.as_ptr(), prefix_address);
        Err(Rejected {
            reason: Error::WouldBlock,
            value: prefix,
        })
    });
    assert_eq!(refused, Some(Err(Error::WouldBlock)));
    assert_eq!(recipients.front().ok_or(Error::NotFound)?.client(), both);
    recipients
        .try_admit_prefix(|prefix, _| {
            assert_eq!(prefix.as_ptr(), prefix_address);
            let (expected_prefix, expected_body) = expected_notice.split_at(prefix.len());
            assert_eq!(prefix.bytes(), expected_prefix);
            assert_eq!(body.bytes(), expected_body);
            Ok(())
        })
        .ok_or(Error::NotFound)??;
    assert!(recipients.is_empty());
    assert!(owner.take_output().is_none());

    let second = [0x42; 4096];
    owner.ingest(publisher, &put(&key, &second, 100, 8)?, 0, &mut blocks)?;
    let mut stop_query = [0; ipc::CONTROL_FIXED_LEN];
    ipc::Stop {
        key: &key,
        id: RequestId([1; 8]),
    }
    .encode(&mut stop_query)?;
    owner.ingest(both, &stop_query, 0, &mut blocks)?;
    assert_eq!(owner.snapshot().output_bytes, reply_len + notice_len);
    owner.ingest(both, &stop_monitor, 0, &mut blocks)?;
    assert_eq!(owner.snapshot().output_frames, 1);
    assert_eq!(owner.snapshot().output_bytes, reply_len);
    let output = owner.take_output().ok_or(Error::NotFound)?;
    assert!(output.clients().eq([query]));
    let bytes = result_bytes(&output)?;
    assert_eq!(ipc::ResultMessage::decode(&bytes)?.payload, second);
    assert!(owner.take_output().is_none());
    Ok(())
}

#[cfg(feature = "shared-frame")]
#[test]
fn split_monitor_fanout_keeps_the_original_prefix_through_retry() -> Result<(), Error> {
    let key = [0x29; 64];
    let payload = [0x41; 4096];
    let mut instance = Instance::new();
    let mut owner = LocalOwner::new(&mut instance, Limits::default())?;
    let publisher = owner.connect()?;
    let query = owner.connect()?;
    let monitor_clients = [owner.connect()?, owner.connect()?];
    let mut scratch = [];
    let mut blocks = blocks(&mut scratch);
    owner.ingest(query, &get(&key, 1, 8)?, 0, &mut blocks)?;
    let mut start = [0; ipc::CONTROL_FIXED_LEN];
    Monitor {
        block_type: 8,
        get: 0,
        get_response: 0,
        put: 1,
        key: Some(&key),
    }
    .encode(false, &mut start)?;
    for monitor in monitor_clients {
        owner.ingest(monitor, &start, 0, &mut blocks)?;
    }
    owner.ingest(publisher, &put(&key, &payload, 100, 8)?, 0, &mut blocks)?;
    let output = owner.take_output().ok_or(Error::NotFound)?;
    assert!(
        output
            .clients()
            .eq([query, monitor_clients[0], monitor_clients[1]])
    );
    let (destination, body) = output.into_parts();
    let Destination::Block(mut recipients) = destination else {
        return Err(Error::InvalidInput);
    };
    assert_eq!(recipients.try_admit_prefix(|_, _| Ok(())), Some(Ok(())));
    let prefix = recipients.front().ok_or(Error::NotFound)?.prefix().as_ptr();
    let first = recipients.try_share_monitor_prefix()?.clone();
    assert_eq!(first.bytes().as_ptr(), prefix);
    assert!(first.ptr_eq(recipients.try_share_monitor_prefix()?));
    assert_eq!(
        recipients.front().ok_or(Error::NotFound)?.client(),
        monitor_clients[0]
    );
    recipients.advance();
    assert!(recipients.try_admit_prefix(|_, _| Ok(())).is_none());
    assert_eq!(
        recipients.front().ok_or(Error::NotFound)?.client(),
        monitor_clients[1]
    );
    let second = recipients.try_share_monitor_prefix()?.clone();
    assert!(first.ptr_eq(&second));
    recipients.advance();
    assert!(recipients.is_empty());

    let wire = wire_bytes(FrameParts::new(second.bytes(), body.bytes())?)?;
    let notice = ipc::MonitorPut::decode(&wire)?;
    assert_eq!(notice.key, &key);
    assert_eq!(notice.payload, payload);
    Ok(())
}
