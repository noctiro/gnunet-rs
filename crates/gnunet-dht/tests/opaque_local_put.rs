//! Local validation, cache placement and original forwarding boundaries.
#![cfg(feature = "alloc")]
use core::num::NonZeroUsize;
use gnunet_block::ReplyEvaluation;
use gnunet_dht::{
    network::{
        Filter, Job, JobKind, KeyedValidity, NetworkBlocks, NetworkOwner, Peer, Policy, Work,
    },
    path,
    routing::{Estimate, PeerBloom, peer_key},
    service::{
        Blocks, CacheAction, CacheQueueLimits, Instance, Limits, LocalOwner, Outcome,
        TypeCapability, ValidatedReply, Validity,
    },
};
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_hash::hash512;
use gnunet_types::{Entropy, Error};
use gnunet_wire::official::{
    AbsoluteTime, FrameBuffer,
    dht::{PUT_FIXED_LEN, Path, PutMessage, RouteOptions, ipc},
};
const KIND: u32 = 65000;
struct Registry {
    capability: Result<TypeCapability, Error>,
    validity: Validity,
    validations: usize,
}
impl Registry {
    fn absent() -> Self {
        Self {
            capability: Ok(TypeCapability::Absent),
            validity: Validity::Invalid,
            validations: 0,
        }
    }
}
impl Blocks for Registry {
    fn type_capability(&self, _: u32) -> Result<TypeCapability, Error> {
        self.capability
    }
    fn query(&mut self, _: u32, _: &[u8; 64], _: &[u8]) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn validate(&mut self, _: u32, _: &[u8; 64], _: &[u8], _: u64) -> Result<Validity, Error> {
        self.validations += 1;
        Ok(self.validity)
    }
    fn reply(&mut self, _: u32, _: ValidatedReply<'_>) -> Result<ReplyEvaluation, Error> {
        Err(Error::Unsupported)
    }
}
impl NetworkBlocks for Registry {
    fn validate_derived(
        &mut self,
        _: u32,
        _: &[u8],
        _: Option<&[u8; 64]>,
        _: u64,
    ) -> Result<KeyedValidity, Error> {
        Err(Error::Unsupported)
    }
    fn filter(&mut self, _: u32, _: Option<&[u8]>, _: usize, _: u32) -> Result<Filter, Error> {
        Err(Error::Unsupported)
    }
    fn filtered_reply(
        &mut self,
        _: u32,
        _: ValidatedReply<'_>,
        _: &mut Filter,
    ) -> Result<ReplyEvaluation, Error> {
        Err(Error::Unsupported)
    }
}
struct NoEntropy;
impl Entropy for NoEntropy {
    fn fill(&mut self, _: &mut [u8]) -> Result<(), Error> {
        Err(Error::Entropy)
    }
}
struct ZeroEntropy;
impl Entropy for ZeroEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        bytes.fill(0);
        Ok(())
    }
}
fn owner(instance: &mut Instance) -> Result<NetworkOwner<'_>, Error> {
    NetworkOwner::new(
        LocalOwner::new(instance, Limits::default())?,
        [1; 32],
        gnunet_dht::network::Limits::default(),
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )
}
fn frame(kind: u32) -> Result<Vec<u8>, Error> {
    frame_with_options(kind, 1)
}
fn frame_with_options(kind: u32, options: u32) -> Result<Vec<u8>, Error> {
    frame_with_replication(kind, options, 1)
}

fn frame_with_replication(kind: u32, options: u32, replication: u32) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; 88 + b"opaque bytes".len()];
    ipc::Put {
        block_type: kind,
        options,
        replication,
        expiration: AbsoluteTime::from_micros(10_000_000),
        key: &[3; 64],
        payload: b"opaque bytes",
    }
    .encode(&mut bytes)?;
    Ok(bytes)
}

fn large_put(marker: u8) -> Result<FrameBuffer, Error> {
    let payload = vec![marker; 32 * 1024];
    let mut frame = FrameBuffer::zeroed(ipc::PUT_FIXED_LEN + payload.len(), 16)?;
    ipc::Put {
        block_type: KIND,
        options: u32::from(RouteOptions::DEMULTIPLEX_EVERYWHERE.bits()),
        replication: 1,
        expiration: AbsoluteTime::from_micros(10_000_000),
        key: &[3; 64],
        payload: &payload,
    }
    .encode(frame.bytes_mut())?;
    Ok(frame)
}

#[test]
fn local_put_rejects_excess_replication_before_block_or_routing_work() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = owner(&mut instance)?;
    let client = owner.connect_client()?;
    let options = u32::from(RouteOptions::DEMULTIPLEX_EVERYWHERE.bits());
    let mut blocks = Registry {
        capability: Ok(TypeCapability::Installed),
        validity: Validity::Valid,
        validations: 0,
    };
    let (local, network) = (owner.local_snapshot(), owner.snapshot());
    for replication in [17, u32::MAX] {
        let frame = frame_with_replication(KIND, options, replication)?;
        assert_eq!(
            owner.ingest_client(client, &frame, 10, &mut blocks, &mut NoEntropy),
            Err(Error::InvalidInput)
        );
        assert_eq!(blocks.validations, 0);
        assert_eq!((owner.local_snapshot(), owner.snapshot()), (local, network));
    }
    let frame = frame_with_replication(KIND, options, 16)?;
    assert_eq!(
        owner.ingest_client(client, &frame, 10, &mut blocks, &mut ZeroEntropy)?,
        Outcome::Cached
    );
    assert_eq!(blocks.validations, 1);
    assert_eq!(owner.local_snapshot().cache_records, 1);
    assert_eq!(owner.snapshot().unrouted_puts, 1);
    Ok(())
}

#[test]
fn put_refusal_preserves_input_and_admission_order() -> Result<(), Error> {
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
        gnunet_dht::network::Limits::default(),
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )?;
    let client = owner.connect_client()?;
    let peer = owner.connect_peer([2; 32])?;
    let mut blocks = Registry {
        capability: Ok(TypeCapability::Installed),
        ..Registry::absent()
    };
    let mut subscription = [0; ipc::MONITOR_LEN];
    ipc::Monitor {
        block_type: KIND,
        get: 0,
        get_response: 0,
        put: 1,
        key: None,
    }
    .encode(false, &mut subscription)?;
    owner.ingest_client(client, &subscription, 0, &mut blocks, &mut NoEntropy)?;
    let mut hello = [0; 4];
    ipc::encode_hello(None, true, &mut hello)?;
    owner.ingest_client(client, &hello, 0, &mut blocks, &mut NoEntropy)?;

    let mut frame = large_put(0x5a)?;
    let start = frame.as_ptr();
    let payload = frame[ipc::PUT_FIXED_LEN..].as_ptr();
    let charge = frame.retained_bytes();
    let local = owner.local_snapshot();
    let network = owner.snapshot();
    for (validity, error) in [
        (Validity::Invalid, Error::Authentication),
        (Validity::Valid, Error::Capacity),
    ] {
        blocks.validity = validity;
        assert_eq!(
            owner.ingest_client_frame(client, frame.input(), 10, &mut blocks, &mut NoEntropy),
            Err(error)
        );
        assert_eq!(owner.local_snapshot(), local);
        assert_eq!(owner.snapshot(), network);
        assert_eq!(owner.put_stats().accepted, 0);
        assert_eq!(frame.as_ptr(), start);
        assert!(matches!(
            ipc::Request::decode(&frame)?,
            ipc::Request::Put(_)
        ));
    }
    owner.take_local_output().ok_or(Error::NotFound)?;
    assert_eq!(
        owner.ingest_client_frame(client, frame.input(), 10, &mut blocks, &mut NoEntropy)?,
        Outcome::Cached,
    );
    assert!(frame.is_empty());
    assert_eq!(blocks.validations, 3);
    assert_eq!(owner.local_snapshot().cache_bytes, charge);
    assert_eq!(owner.local_snapshot().output_frames, 1);
    assert_eq!(owner.put_stats().payload_bytes, charge);
    let intent = owner.unrouted_puts().next().ok_or(Error::NotFound)?.put;
    assert_eq!(intent.diagnostic(), peer.diagnostic() + 1);
    let Work::Send { job, frame, .. } = owner.work().next().ok_or(Error::NotFound)? else {
        return Err(Error::Conflict);
    };
    assert_eq!(job.diagnostic(), intent.diagnostic() + 1);
    assert_eq!(frame.slices()[1].as_ptr(), payload);
    owner.admitted(job, peer)?;
    assert_eq!(owner.put_stats().payload_bytes, 0);
    assert_eq!(owner.local_snapshot().cache_bytes, charge);
    owner.tick(10_000_001, &mut blocks, &mut NoEntropy)?;
    assert_eq!(owner.local_snapshot().cache_bytes, 0);
    Ok(())
}

#[test]
fn owned_put_keeps_exact_fit_in_each_retention_budget() -> Result<(), Error> {
    let mut template = large_put(0x5b)?;
    let full = template.retained_bytes();
    let payload_len = template.len() - ipc::PUT_FIXED_LEN;
    // Each row is cache budget, intent budget, and whether ingress transfers.
    for (cache_bytes, unrouted_put_bytes, detach) in [
        (full, full, true),
        (payload_len, full, false),
        (full, payload_len, false),
        (full, payload_len - 1, false),
    ] {
        let mut instance = Instance::new();
        let mut owner = NetworkOwner::new(
            LocalOwner::new(
                &mut instance,
                Limits {
                    cache_bytes,
                    ..Limits::default()
                },
            )?,
            [1; 32],
            gnunet_dht::network::Limits {
                unrouted_put_bytes,
                ..gnunet_dht::network::Limits::default()
            },
            Policy {
                estimate: Estimate::new(1.0)?,
            },
        )?;
        let client = owner.connect_client()?;
        let mut blocks = Registry {
            capability: Ok(TypeCapability::Installed),
            validity: Validity::Valid,
            ..Registry::absent()
        };
        let original = template.as_ptr();
        let outcome =
            owner.ingest_client_frame(client, template.input(), 10, &mut blocks, &mut NoEntropy);
        if unrouted_put_bytes < payload_len {
            assert_eq!(outcome, Err(Error::Capacity));
            assert_eq!(owner.local_snapshot().cache_records, 0);
            assert_eq!(owner.put_stats().retained, 0);
        } else {
            assert_eq!(outcome?, Outcome::Cached);
            let charge = if detach { full } else { payload_len };
            assert_eq!(owner.local_snapshot().cache_bytes, charge);
            assert_eq!(owner.put_stats().payload_bytes, charge);
        }
        if detach {
            assert!(template.is_empty());
            template = large_put(0x5b)?;
        } else {
            assert_eq!(template.as_ptr(), original);
            assert_eq!(template.retained_bytes(), full);
        }
    }

    let mut instance = Instance::new();
    let mut owner = NetworkOwner::new(
        LocalOwner::new(
            &mut instance,
            Limits {
                cache_bytes: 2 * payload_len,
                ..Limits::default()
            },
        )?,
        [1; 32],
        gnunet_dht::network::Limits::default(),
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )?;
    let client = owner.connect_client()?;
    let mut blocks = Registry {
        capability: Ok(TypeCapability::Installed),
        validity: Validity::Valid,
        ..Registry::absent()
    };
    owner.ingest_client(client, &template, 10, &mut blocks, &mut NoEntropy)?;
    let mut second = large_put(0x5c)?;
    assert_eq!(
        owner.ingest_client_frame(client, second.input(), 10, &mut blocks, &mut NoEntropy)?,
        Outcome::Cached,
    );
    assert!(!second.is_empty());
    assert_eq!(owner.local_snapshot().cache_records, 2);
    assert_eq!(owner.local_snapshot().cache_bytes, 2 * payload_len);
    Ok(())
}

#[test]
fn external_cache_counts_receive_backing_independently_of_forwarding() -> Result<(), Error> {
    const VALUE: u8 = 0x5d;
    for (fits_cache_queue, fits_full_backing) in [(true, true), (true, false), (false, false)] {
        let mut input = large_put(VALUE)?;
        let payload_len = input.len() - ipc::PUT_FIXED_LEN;
        let original = input[ipc::PUT_FIXED_LEN..].as_ptr();
        let capacity = input.retained_bytes();
        let queue_bytes = if fits_full_backing {
            capacity
        } else {
            payload_len - usize::from(!fits_cache_queue)
        };
        let mut instance = Instance::new();
        let local = LocalOwner::with_external_cache(
            &mut instance,
            Limits {
                cache_bytes: payload_len,
                ..Limits::default()
            },
            CacheQueueLimits {
                requests: NonZeroUsize::MIN,
                bytes: NonZeroUsize::new(queue_bytes).ok_or(Error::InvalidInput)?,
            },
        )?;
        let mut owner = NetworkOwner::new(
            local,
            [1; 32],
            gnunet_dht::network::Limits {
                unrouted_put_bytes: capacity,
                ..gnunet_dht::network::Limits::default()
            },
            Policy {
                estimate: Estimate::new(1.0)?,
            },
        )?;
        let mut blocks = Registry {
            capability: Ok(TypeCapability::Installed),
            validity: Validity::Valid,
            ..Registry::absent()
        };
        let client = owner.connect_client()?;
        assert_eq!(
            owner.ingest_client_frame(client, input.input(), 10, &mut blocks, &mut NoEntropy)?,
            Outcome::UncachedPut
        );
        assert!(input.is_empty());
        assert_eq!(owner.put_stats().payload_bytes, capacity);
        assert_eq!(owner.local_snapshot().cache_records, 0);
        match (fits_cache_queue, owner.take_cache_action()) {
            (true, Some(CacheAction::Store(row))) => {
                let bytes = row.payload.bytes();
                let shared = fits_full_backing && cfg!(feature = "shared-frame");
                assert_eq!(bytes.len(), payload_len);
                assert!(bytes.iter().all(|byte| *byte == VALUE));
                assert_eq!(bytes.as_ptr() == original, shared);
                assert_eq!(
                    row.payload.retained_bytes(),
                    if shared { capacity } else { payload_len }
                );
            }
            (false, None) => {}
            _ => return Err(Error::Conflict),
        }
    }
    Ok(())
}

fn outgoing<'id>(owner: &NetworkOwner<'id>) -> Result<(Job<'id>, Peer<'id>), Error> {
    for work in owner.work() {
        if let Work::Send {
            job,
            peer,
            kind: JobKind::Put,
            frame,
            ..
        } = work
        {
            let bytes = frame.to_vec()?;
            let put = PutMessage::decode(&bytes)?;
            assert_eq!(put.block_type, KIND);
            assert_eq!(put.key, &[3; 64]);
            assert_eq!(put.payload, b"opaque bytes");
            assert_eq!(put.expiration.as_micros(), 10_000_000);
            assert_eq!(put.options, RouteOptions::DEMULTIPLEX_EVERYWHERE);
            assert_eq!(put.desired_replication_level, 1);
            assert_eq!(put.hop_count, 1);
            return Ok((job, peer));
        }
    }
    Err(Error::NotFound)
}
#[test]
fn absent_initial_put_transits_without_cache_or_send_receipt() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = owner(&mut instance)?;
    let client = owner.connect_client()?;
    owner.connect_peer([2; 32])?;
    let mut blocks = Registry::absent();
    assert_eq!(
        owner.ingest_client(client, &frame(KIND)?, 10, &mut blocks, &mut NoEntropy)?,
        Outcome::OpaquePut
    );
    assert_eq!(blocks.validations, 0);
    assert_eq!(owner.local_snapshot().cache_records, 0);
    assert_eq!(owner.local_snapshot().output_frames, 0);
    let before = owner.put_stats();
    assert_eq!(before.accepted, 1);
    assert_eq!(before.submitted, 0);
    assert_eq!(before.retained, 1);
    let (job, peer) = outgoing(&owner)?;
    owner.disconnect_client(client)?;
    assert_eq!(owner.put_stats().retained, 1);
    owner.admitted(job, peer)?;
    assert_eq!(owner.put_stats().submitted, 1);
    assert_eq!(owner.put_stats().retained, 0);
    owner.tick(5_000_020, &mut blocks, &mut NoEntropy)?;
    assert!(owner.work().next().is_none());
    Ok(())
}

#[test]
fn tracked_put_fanout_fits_as_a_batch_and_signs_for_each_original_peer() -> Result<(), Error> {
    struct FixedEntropy;
    impl Entropy for FixedEntropy {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
            bytes.fill(0xff);
            Ok(())
        }
    }
    const PAYLOAD: &[u8] = b"tracked opaque block";
    const EXPIRATION: u64 = 10_000_000;
    let mut input = vec![0; ipc::PUT_FIXED_LEN + PAYLOAD.len()];
    ipc::Put {
        block_type: KIND,
        options: u32::from(RouteOptions::RECORD_ROUTE.bits()),
        replication: 2,
        expiration: AbsoluteTime::from_micros(EXPIRATION),
        key: &[3; 64],
        payload: PAYLOAD,
    }
    .encode(&mut input)?;
    let frame_size = PUT_FIXED_LEN + 64 + PAYLOAD.len();
    let batch_size = 2 * frame_size;
    let hash = hash512(PAYLOAD);
    for (frame_limit, byte_limit, jobs) in [
        (2, batch_size, 2),
        (2, batch_size - 1, 0),
        (1, batch_size, 0),
    ] {
        let mut instance = Instance::new();
        let mut owner = NetworkOwner::new(
            LocalOwner::new(&mut instance, Limits::default())?,
            [1; 32],
            gnunet_dht::network::Limits {
                output_frames: frame_limit,
                output_bytes: byte_limit,
                ..gnunet_dht::network::Limits::default()
            },
            Policy {
                estimate: Estimate::new(1.0)?,
            },
        )?;
        let client = owner.connect_client()?;
        let recipients = [[2; 32], [4; 32]];
        let peers = [
            owner.connect_peer(recipients[0])?,
            owner.connect_peer(recipients[1])?,
        ];
        assert_eq!(
            owner.ingest_client(
                client,
                &input,
                10,
                &mut Registry::absent(),
                &mut FixedEntropy
            )?,
            Outcome::OpaquePut
        );
        let snapshot = owner.snapshot();
        assert_eq!(
            (snapshot.jobs, snapshot.bytes, snapshot.unrouted_puts),
            (jobs, jobs * frame_size, 1)
        );
        assert_eq!(owner.work().count(), jobs);
        if jobs != 0 {
            for (peer, recipient) in peers.into_iter().zip(recipients) {
                let expected = path::region(&hash, EXPIRATION, &[0; 32], &recipient);
                let job = owner
                    .work()
                    .find_map(|work| match work {
                        Work::Sign {
                            job,
                            peer: actual,
                            frame_bytes,
                            ..
                        } if actual == peer && frame_bytes == frame_size => Some(job),
                        _ => None,
                    })
                    .ok_or(Error::NotFound)?;
                assert_eq!(owner.signing_material(job)?, expected);
            }
        }
    }
    Ok(())
}

#[test]
fn untracked_peer_put_shares_wire_prefix_until_the_last_job_retires() -> Result<(), Error> {
    let local = [1; 32];
    let sender = [2; 32];
    let targets = [[3; 32], [4; 32]];
    let request = PutMessage {
        block_type: KIND,
        options: RouteOptions::NONE,
        hop_count: 0,
        desired_replication_level: 2,
        expiration: AbsoluteTime::from_micros(10_000_000),
        peer_bloom: &[0; 128],
        key: &[7; 64],
        truncated_peer: None,
        put_path: Path::empty(),
        sender_signature: None,
        payload: b"one block for two peers",
    };
    let len = request.encoded_len()?;
    let mut input = vec![0; len];
    request.encode(&mut input)?;
    let mut bloom = PeerBloom::empty();
    for identity in [local, sender, targets[0], targets[1]] {
        bloom.insert_key(&peer_key(&identity));
    }
    let mut expected = vec![0; len];
    PutMessage {
        hop_count: 1,
        peer_bloom: bloom.as_bytes(),
        ..request
    }
    .encode(&mut expected)?;

    let mut instance = Instance::new();
    let mut owner = NetworkOwner::new(
        LocalOwner::new(&mut instance, Limits::default())?,
        local,
        gnunet_dht::network::Limits {
            output_frames: 4,
            output_bytes: 2 * len,
            ..gnunet_dht::network::Limits::default()
        },
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )?;
    let upstream = owner.connect_peer(sender)?;
    for target in targets {
        owner.connect_peer(target)?;
    }
    let subscriber = owner.connect_client()?;
    let mut monitor = [0; ipc::MONITOR_LEN];
    ipc::Monitor {
        block_type: KIND,
        get: 0,
        get_response: 0,
        put: 1,
        key: Some(request.key),
    }
    .encode(false, &mut monitor)?;
    let mut blocks = Registry::absent();
    let mut entropy = ZeroEntropy;
    owner.ingest_client(subscriber, &monitor, 0, &mut blocks, &mut entropy)?;

    for (now, admit) in [(1, true), (2, false)] {
        owner.ingest_peer(upstream, &input, now, &mut blocks, &mut entropy)?;
        assert_eq!(owner.snapshot().bytes, 2 * len);
        assert_eq!(
            owner.ingest_peer(upstream, &input, now, &mut blocks, &mut entropy),
            Err(Error::Capacity)
        );
        let (discard, keep, target, allocation) = {
            let mut work = owner.work();
            let Some(Work::Send {
                job: discard,
                frame: first,
                ..
            }) = work.next()
            else {
                return Err(Error::NotReady);
            };
            let Some(Work::Send {
                job: keep,
                peer: target,
                frame: second,
                ..
            }) = work.next()
            else {
                return Err(Error::NotReady);
            };
            let slices = [&expected[..PUT_FIXED_LEN], &expected[PUT_FIXED_LEN..]];
            assert_eq!(first.wire()?.slices(), slices);
            assert_eq!(second.wire()?.slices(), slices);
            assert_eq!(first.slices()[0].as_ptr(), second.slices()[0].as_ptr());
            (discard, keep, target, first.slices()[0].as_ptr())
        };
        owner.cancel_job(discard)?;
        assert_eq!(owner.snapshot().bytes, len);
        assert!(owner.take_ready_monitor().is_none());
        let Some(Work::Send {
            job, peer, frame, ..
        }) = owner.next_work()
        else {
            return Err(Error::NotReady);
        };
        assert_eq!((job, peer), (keep, target));
        assert_eq!(frame.slices()[0].as_ptr(), allocation);
        if admit {
            owner.admitted(keep, target)?;
        } else {
            owner.cancel_job(keep)?;
        }
        assert_eq!(owner.snapshot().bytes, 0);
        assert!(owner.next_work().is_none());
        let notice = owner.take_ready_monitor().ok_or(Error::NotFound)?;
        let notice = ipc::MonitorPut::decode(notice.contiguous().ok_or(Error::NotFound)?)?;
        let flags = RouteOptions::from_bits(notice.options as u16);
        assert_eq!(flags.contains(RouteOptions::LAST_HOP), !admit);
        assert!(owner.take_ready_monitor().is_none());
    }
    Ok(())
}

#[test]
fn peer_monitor_waits_for_original_admission_or_issued_signing_retirement() -> Result<(), Error> {
    let sender = EddsaPrivateKey::from_seed([4; 32]);
    let receiver = EddsaPrivateKey::from_seed([1; 32]);
    let local_identity = *receiver.public_key().as_bytes();
    let payload = [0x57; 4096];
    let key = [3; 64];
    let expiry = 10_000_000;
    let signature = sender.sign(
        path::PURPOSE,
        &path::region(&hash512(&payload), expiry, &[0; 32], &local_identity),
    )?;
    let incoming = PutMessage {
        block_type: KIND,
        options: RouteOptions::RECORD_ROUTE,
        hop_count: 1,
        desired_replication_level: 2,
        expiration: AbsoluteTime::from_micros(expiry),
        peer_bloom: &[0; 128],
        key: &key,
        truncated_peer: None,
        put_path: Path::empty(),
        sender_signature: Some(signature.as_bytes()),
        payload: &payload,
    };
    let mut wire = vec![0; incoming.encoded_len()?];
    incoming.encode(&mut wire)?;
    let mut registration = [0; 80];
    ipc::Monitor {
        block_type: KIND,
        get: 0,
        get_response: 0,
        put: 1,
        key: Some(&key),
    }
    .encode(false, &mut registration)?;
    for admit in [false, true] {
        let mut instance = Instance::new();
        let mut owner = NetworkOwner::new(
            LocalOwner::new(&mut instance, Limits::default())?,
            local_identity,
            gnunet_dht::network::Limits::default(),
            Policy {
                estimate: Estimate::new(1.0)?,
            },
        )?;
        let subscribers = [owner.connect_client()?, owner.connect_client()?];
        let mut blocks = Registry::absent();
        let mut entropy = ZeroEntropy;
        for subscriber in subscribers {
            owner.ingest_client(subscriber, &registration, 0, &mut blocks, &mut entropy)?;
        }
        let upstream = owner.connect_peer(*sender.public_key().as_bytes())?;
        let targets = [owner.connect_peer([2; 32])?, owner.connect_peer([3; 32])?];
        owner.ingest_peer(upstream, &wire, 1, &mut blocks, &mut entropy)?;
        let jobs = owner
            .work()
            .filter_map(|work| match work {
                Work::Sign { job, peer, .. } => Some((job, peer)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(jobs.len(), targets.len());
        assert_eq!(owner.snapshot().monitor_frames, subscribers.len());
        assert!(owner.take_ready_monitor().is_none());
        let (job, peer) = jobs[0];
        let material = owner.signing_material(job)?;
        owner.sign_started(job)?;
        if admit {
            owner.signed(job, *receiver.sign(path::PURPOSE, &material)?.as_bytes())?;
            owner.admitted(job, peer)?;
        } else {
            for target in targets {
                owner.disconnect_peer(target)?;
            }
            assert!(owner.take_ready_monitor().is_none());
            assert_eq!(owner.snapshot().issued, 1);
            owner.signing_failed(job)?;
        }
        let output = owner.take_ready_monitor().ok_or(Error::NotFound)?;
        assert!(output.clients().eq(subscribers));
        let decoded = ipc::MonitorPut::decode(output.contiguous().ok_or(Error::NotFound)?)?;
        let mut options = RouteOptions::RECORD_ROUTE;
        if !admit {
            options = options | RouteOptions::LAST_HOP;
        }
        assert_eq!(decoded.options, u32::from(options.bits()));
        assert_eq!(decoded.payload, payload);
        assert!(owner.take_ready_monitor().is_none());
    }
    Ok(())
}

#[test]
fn over_quota_validated_put_retains_original_forwarding() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = NetworkOwner::new(
        LocalOwner::new(
            &mut instance,
            Limits {
                cache_bytes: 4,
                ..Limits::default()
            },
        )?,
        [1; 32],
        gnunet_dht::network::Limits::default(),
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )?;
    let client = owner.connect_client()?;
    let peer = owner.connect_peer([2; 32])?;
    let mut blocks = Registry {
        capability: Ok(TypeCapability::Installed),
        validity: Validity::Valid,
        validations: 0,
    };
    assert_eq!(
        owner.ingest_client(client, &frame(KIND)?, 10, &mut blocks, &mut NoEntropy)?,
        Outcome::UncachedPut
    );
    assert_eq!(blocks.validations, 1);
    assert_eq!(owner.local_snapshot().cache_records, 0);
    assert_eq!(owner.put_stats().retained, 1);
    let (job, target) = outgoing(&owner)?;
    assert_eq!(target, peer);
    owner.admitted(job, target)?;
    assert_eq!(owner.put_stats().submitted, 1);
    Ok(())
}
#[test]
fn absent_unrouted_retry_keeps_original_payload_expiry_and_intent() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = owner(&mut instance)?;
    let client = owner.connect_client()?;
    let mut blocks = Registry::absent();
    owner.ingest_client(client, &frame(KIND)?, 10, &mut blocks, &mut NoEntropy)?;
    let original = owner.unrouted_puts().next().ok_or(Error::NotFound)?;
    assert!(owner.work().next().is_none());
    owner.connect_peer([2; 32])?;
    owner.tick(20, &mut blocks, &mut NoEntropy)?;
    let retained = owner.unrouted_puts().next().ok_or(Error::NotFound)?;
    assert_eq!(retained.put, original.put);
    assert_eq!(retained.accepted, original.accepted);
    assert_eq!(retained.expiration, original.expiration);
    assert_eq!(retained.until, original.until);
    assert_eq!(blocks.validations, 0);
    assert_eq!(owner.local_snapshot().cache_records, 0);
    let (job, peer) = outgoing(&owner)?;
    owner.admitted(job, peer)?;
    assert_eq!(owner.put_stats().retained, 0);
    owner.tick(5_000_020, &mut blocks, &mut NoEntropy)?;
    assert!(owner.work().next().is_none());
    Ok(())
}

fn retry_owner(instance: &mut Instance, output_bytes: usize) -> Result<NetworkOwner<'_>, Error> {
    NetworkOwner::new(
        LocalOwner::new(instance, Limits::default())?,
        [1; 32],
        gnunet_dht::network::Limits {
            output_frames: 2,
            output_bytes,
            unrouted_put_lifetime_micros: 100,
            unrouted_put_retry_micros: 10,
            ..gnunet_dht::network::Limits::default()
        },
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )
}

#[test]
fn a_new_job_at_the_same_pressure_does_not_hold_the_original_put_retry() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = retry_owner(&mut instance, PUT_FIXED_LEN * 4)?;
    let client = owner.connect_client()?;
    owner.connect_peer([2; 32])?;
    let mut blocks = Registry::absent();
    let mut entropy = NoEntropy;
    let wire = frame(KIND)?;
    owner.ingest_client(client, &wire, 10, &mut blocks, &mut entropy)?;
    let original = owner.unrouted_puts().next().ok_or(Error::NotFound)?;
    let job = owner.jobs().next().ok_or(Error::NotFound)?.job;
    owner.tick(20, &mut blocks, &mut entropy)?;
    assert_eq!(owner.next_wakeup(), Some(original.until));
    let before = owner.snapshot();

    owner.cancel_job(job)?;
    owner.ingest_client(client, &wire, 21, &mut blocks, &mut entropy)?;
    let replacement = owner.jobs().next().ok_or(Error::NotFound)?;
    let after = owner.snapshot();
    assert_eq!((after.jobs, after.bytes), (before.jobs, before.bytes));
    assert_ne!(replacement.put, Some(original.put));
    assert_eq!(owner.next_wakeup(), Some(20));

    owner.tick(21, &mut blocks, &mut entropy)?;
    assert_eq!(
        owner.jobs().next().map(|row| row.job),
        Some(replacement.job)
    );
    let retried = owner.jobs().nth(1).ok_or(Error::NotFound)?;
    assert_eq!(
        (retried.put, retried.until),
        (Some(original.put), original.until)
    );
    assert_eq!(owner.next_wakeup(), Some(original.until));
    Ok(())
}

#[test]
fn put_blocked_on_bytes_can_retry_without_a_drop_in_job_count() -> Result<(), Error> {
    let mut instance = Instance::new();
    let large = large_put(0x5a)?;
    let capacity = large.len() - ipc::PUT_FIXED_LEN + PUT_FIXED_LEN * 2;
    let mut owner = retry_owner(&mut instance, capacity)?;
    let client = owner.connect_client()?;
    let peer = owner.connect_peer([2; 32])?;
    let mut blocks = Registry::absent();
    let mut entropy = NoEntropy;
    let small = frame(KIND)?;
    owner.ingest_client(client, &large, 10, &mut blocks, &mut entropy)?;
    owner.ingest_client(client, &small, 10, &mut blocks, &mut entropy)?;
    let blocked = owner.unrouted_puts().nth(1).ok_or(Error::NotFound)?;
    let large_job = owner.jobs().next().ok_or(Error::NotFound)?.job;
    owner.tick(20, &mut blocks, &mut entropy)?;
    assert_eq!(owner.next_wakeup(), Some(blocked.until));
    let before = owner.snapshot();
    assert_eq!(before.jobs, 1);

    owner.admitted(large_job, peer)?;
    owner.ingest_client(client, &small, 21, &mut blocks, &mut entropy)?;
    let after = owner.snapshot();
    assert_eq!(after.jobs, before.jobs);
    assert!(after.bytes < before.bytes);
    assert_eq!(owner.next_wakeup(), Some(20));

    owner.tick(21, &mut blocks, &mut entropy)?;
    assert_eq!(owner.snapshot().jobs, 2);
    let retried = owner.jobs().nth(1).ok_or(Error::NotFound)?;
    assert_eq!(
        (retried.put, retried.until),
        (Some(blocked.put), blocked.until)
    );
    Ok(())
}

#[test]
fn put_retry_waits_for_its_signer_and_submission_only_detaches_its_siblings() -> Result<(), Error> {
    let mut instance = Instance::new();
    let signer = EddsaPrivateKey::from_seed([1; 32]);
    let mut owner = NetworkOwner::new(
        LocalOwner::new(&mut instance, Limits::default())?,
        *signer.public_key().as_bytes(),
        gnunet_dht::network::Limits {
            output_frames: 4,
            unrouted_put_lifetime_micros: 100,
            unrouted_put_retry_micros: 10,
            operation_lifetime_micros: 1_000,
            ..gnunet_dht::network::Limits::default()
        },
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )?;
    let client = owner.connect_client()?;
    owner.connect_peer([2; 32])?;
    owner.connect_peer([3; 32])?;
    let mut blocks = Registry::absent();
    let mut entropy = ZeroEntropy;
    let tracked = frame_with_replication(KIND, u32::from(RouteOptions::RECORD_ROUTE.bits()), 2)?;
    owner.ingest_client(client, &tracked, 10, &mut blocks, &mut entropy)?;
    let original = owner.unrouted_puts().next().ok_or(Error::NotFound)?;
    let before = owner.jobs().collect::<Vec<_>>();
    let [issued, unissued] = before.as_slice() else {
        return Err(Error::Conflict);
    };
    owner.sign_started(issued.job)?;
    owner.disconnect_peer(issued.peer)?;
    owner.cancel_job(unissued.job)?;
    owner.connect_peer([4; 32])?;
    assert_eq!(owner.next_wakeup(), Some(110));
    owner.tick(30, &mut blocks, &mut entropy)?;
    assert_eq!(owner.snapshot().jobs, 1);
    assert!(matches!(owner.next_work(), Some(Work::Retire { job, .. }) if job == issued.job));

    owner.signing_failed(issued.job)?;
    assert_eq!(owner.next_wakeup(), Some(0));
    owner.tick(31, &mut blocks, &mut entropy)?;
    assert_eq!(
        owner.unrouted_puts().next().ok_or(Error::NotFound)?.put,
        original.put
    );
    let Some(Work::Sign {
        job, peer, until, ..
    }) = owner.next_work()
    else {
        return Err(Error::NotReady);
    };
    assert_eq!(until, original.until);
    let signature = signer.sign(path::PURPOSE, &owner.signing_material(job)?)?;
    let sibling = owner.jobs().nth(1).ok_or(Error::NotFound)?;
    let sibling_signature = signer.sign(path::PURPOSE, &owner.signing_material(sibling.job)?)?;
    owner.sign_started(job)?;
    owner.signed(job, *signature.as_bytes())?;
    owner.sign_started(sibling.job)?;

    owner.ingest_client(client, &tracked, 32, &mut blocks, &mut entropy)?;
    let other = owner.unrouted_puts().nth(1).ok_or(Error::NotFound)?;
    let other_jobs = owner
        .jobs()
        .filter(|row| row.put == Some(other.put))
        .collect::<Vec<_>>();
    let [other_issued, other_unissued] = other_jobs.as_slice() else {
        return Err(Error::Conflict);
    };
    owner.sign_started(other_issued.job)?;
    assert_eq!(owner.admitted(job, peer)?, Some(original.put));
    assert!(!owner.owns_unrouted_put(original.put));
    let sibling_info = owner.job_info(sibling.job).ok_or(Error::NotFound)?;
    assert_eq!(sibling_info.put, None);
    assert_eq!(sibling_info.until, original.until);
    assert!(sibling_info.issued && !sibling_info.retiring);
    assert_eq!(
        owner.job_info(other_issued.job).ok_or(Error::NotFound)?.put,
        Some(other.put)
    );

    owner.expire_unrouted_put(other.put)?;
    assert!(!owner.owns_job(other_unissued.job));
    let tombstone = owner.job_info(other_issued.job).ok_or(Error::NotFound)?;
    assert!(tombstone.issued && tombstone.retiring);
    assert_eq!(tombstone.put, Some(other.put));
    assert!(!owner.job_info(sibling.job).ok_or(Error::NotFound)?.retiring);
    owner.retired(other_issued.job)?;
    owner.signed(sibling.job, *sibling_signature.as_bytes())?;
    assert_eq!(owner.admitted(sibling.job, sibling.peer)?, None);
    assert_eq!(owner.snapshot().jobs, 0);
    assert_eq!(owner.put_stats().submitted, 1);
    assert_eq!(owner.put_stats().expired, 1);
    assert_eq!(owner.put_stats().payload_bytes, 0);
    Ok(())
}

#[test]
fn installed_invalid_provider_error_and_any_cannot_gain_opaque_permission() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = owner(&mut instance)?;
    let client = owner.connect_client()?;
    let mut blocks = Registry {
        capability: Ok(TypeCapability::Installed),
        validity: Validity::Invalid,
        validations: 0,
    };
    assert_eq!(
        owner.ingest_client(client, &frame(KIND)?, 10, &mut blocks, &mut NoEntropy),
        Err(Error::Authentication)
    );
    assert_eq!(blocks.validations, 1);
    assert_eq!(owner.put_stats().accepted, 0);
    assert!(owner.work().next().is_none());
    blocks.capability = Err(Error::WouldBlock);
    assert_eq!(
        owner.ingest_client(client, &frame(KIND)?, 10, &mut blocks, &mut NoEntropy),
        Err(Error::WouldBlock)
    );
    blocks.capability = Ok(TypeCapability::Absent);
    assert_eq!(
        owner.ingest_client(client, &frame(0)?, 10, &mut blocks, &mut NoEntropy),
        Err(Error::InvalidInput)
    );
    owner.ingest_client(client, &frame(KIND)?, 10, &mut blocks, &mut NoEntropy)?;
    blocks.capability = Ok(TypeCapability::Installed);
    owner.connect_peer([2; 32])?;
    owner.tick(20, &mut blocks, &mut NoEntropy)?;
    let failure = owner.take_unrouted_failure().ok_or(Error::NotFound)?;
    assert_eq!(failure.reason, Error::Authentication);
    assert_eq!(owner.put_stats().retained, 0);
    assert_eq!(owner.put_stats().submitted, 0);
    assert!(owner.work().next().is_none());
    assert_eq!(owner.local_snapshot().cache_records, 0);
    Ok(())
}

#[test]
fn indexed_job_membership_preserves_foreign_brand_holes_and_signing_tombstones() -> Result<(), Error>
{
    let mut first_instance = Instance::new();
    let mut second_instance = Instance::new();
    let mut first = owner(&mut first_instance)?;
    let mut second = owner(&mut second_instance)?;
    let client = first.connect_client()?;
    let foreign_client = second.connect_client()?;
    first.connect_peer([2; 32])?;
    second.connect_peer([2; 32])?;
    let mut blocks = Registry::absent();
    let bytes = frame(KIND)?;
    for _ in 0..128 {
        first.ingest_client(client, &bytes, 10, &mut blocks, &mut NoEntropy)?;
    }
    second.ingest_client(foreign_client, &bytes, 10, &mut blocks, &mut NoEntropy)?;
    let originals: Vec<_> = first.jobs().map(|info| info.job).collect();
    assert_eq!(originals.len(), 128);
    let (foreign, _) = outgoing(&second)?;
    assert_eq!(foreign.diagnostic(), originals[0].diagnostic());
    assert_ne!(foreign, originals[0]);
    assert!(!first.owns_job(foreign));
    assert!(first.job_info(foreign).is_none());
    assert_eq!(first.cancel_job(foreign), Err(Error::InvalidInput));
    assert_eq!(first.snapshot().jobs, 128);

    // Retire genuine alternating rows, then admit new intents across the
    // resulting serial gaps. No serial can recreate a canceled capability.
    for &job in originals.iter().step_by(2) {
        first.cancel_job(job)?;
    }
    for _ in 0..64 {
        first.ingest_client(client, &bytes, 20, &mut blocks, &mut NoEntropy)?;
    }
    assert_eq!(first.snapshot().jobs, 128);
    for (index, &job) in originals.iter().enumerate() {
        assert_eq!(first.owns_job(job), index % 2 != 0);
        assert_eq!(first.job_info(job).is_some(), index % 2 != 0);
    }
    assert_eq!(first.cancel_job(originals[0]), Err(Error::Stale));
    for info in first.jobs() {
        let found = first.job_info(info.job).ok_or(Error::NotFound)?;
        assert_eq!(found.job, info.job);
        assert_eq!(found.peer, info.peer);
        assert_eq!(found.until, info.until);
        assert_eq!(found.put, info.put);
        assert!(!found.issued && !found.retiring);
    }

    let tracked = frame_with_options(KIND, u32::from(RouteOptions::RECORD_ROUTE.bits()))?;
    first.ingest_client(client, &tracked, 30, &mut blocks, &mut NoEntropy)?;
    let signing = first
        .work()
        .find_map(|work| match work {
            Work::Sign { job, .. } => Some(job),
            _ => None,
        })
        .ok_or(Error::NotFound)?;
    let original = first.job_info(signing).ok_or(Error::NotFound)?;
    assert!(original.put.is_some());
    // These are explicit pure-owner caller inputs, not native PILS evidence.
    first.sign_started(signing)?;
    first.cancel_job(signing)?;
    assert!(first.owns_job(signing));
    let tombstone = first.job_info(signing).ok_or(Error::NotFound)?;
    assert!(tombstone.issued && tombstone.retiring);
    assert_eq!(tombstone.until, original.until);
    assert_eq!(tombstone.put, original.put);
    assert!(
        first
            .work()
            .any(|work| matches!(work, Work::Retire { job, .. } if job == signing))
    );
    assert_eq!(first.retired(foreign), Err(Error::InvalidInput));
    first.close();
    assert_eq!(first.snapshot().jobs, 1);
    assert!(first.owns_job(signing));
    first.retired(signing)?;
    assert!(!first.owns_job(signing));
    assert!(first.job_info(signing).is_none());
    assert_eq!(first.retired(signing), Err(Error::Stale));
    assert_eq!(first.snapshot().jobs, 0);
    Ok(())
}
