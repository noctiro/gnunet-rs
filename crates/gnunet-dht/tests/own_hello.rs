//! DHT announcement and GET routing with a controlled BLOCK provider.
#![cfg(feature = "alloc")]
use gnunet_block::{
    BlockType, ReplyEvaluation,
    bloom::{BloomGroup, NativeEndian},
};
use gnunet_dht::{
    network::{Filter, JobKind, KeyedValidity, NetworkBlocks, NetworkOwner, Policy, Work},
    routing::{Estimate, peer_key},
    service::{Blocks, Instance, Limits, LocalOwner, TypeCapability, ValidatedReply, Validity},
};
use gnunet_types::{Entropy, Error};
use gnunet_wire::official::{
    AbsoluteTime,
    dht::{GetMessage, ResultMessage, RouteOptions, ipc},
};

struct Registry {
    valid: bool,
    known: Option<[u8; 64]>,
}
impl Blocks for Registry {
    fn type_capability(&self, kind: u32) -> Result<TypeCapability, Error> {
        Ok(if kind == 13 {
            TypeCapability::Installed
        } else {
            TypeCapability::Absent
        })
    }
    fn query(&mut self, kind: u32, _: &[u8; 64], xquery: &[u8]) -> Result<(), Error> {
        if kind == 13 && xquery.is_empty() {
            Ok(())
        } else {
            Err(Error::Unsupported)
        }
    }
    fn validate(
        &mut self,
        kind: u32,
        key: &[u8; 64],
        payload: &[u8],
        now: u64,
    ) -> Result<Validity, Error> {
        Ok(
            if self.valid
                && kind == 13
                && payload.len() == 104
                && *key == peer_key(payload[..32].try_into().map_err(|_| Error::Truncated)?)
                && AbsoluteTime::decode(&payload[96..])?.as_micros() >= now
            {
                Validity::Valid
            } else {
                Validity::Invalid
            },
        )
    }
    fn reply(
        &mut self,
        requested: u32,
        candidate: ValidatedReply<'_>,
    ) -> Result<ReplyEvaluation, Error> {
        if matches!(requested, 0 | 13) && candidate.kind() == 13 {
            Ok(ReplyEvaluation::More)
        } else {
            Err(Error::Unsupported)
        }
    }
}
impl NetworkBlocks for Registry {
    fn validate_derived(
        &mut self,
        kind: u32,
        payload: &[u8],
        _: Option<&[u8; 64]>,
        now: u64,
    ) -> Result<KeyedValidity, Error> {
        if kind != 13 {
            return Err(Error::Unsupported);
        }
        let key = peer_key(
            payload
                .get(..32)
                .ok_or(Error::Truncated)?
                .try_into()
                .map_err(|_| Error::Truncated)?,
        );
        Ok(match self.validate(kind, &key, payload, now)? {
            Validity::Valid => KeyedValidity::Valid(key),
            Validity::Invalid => KeyedValidity::Invalid,
            Validity::Unsupported => KeyedValidity::Unsupported,
        })
    }
    fn filter(
        &mut self,
        kind: u32,
        raw: Option<&[u8]>,
        size: usize,
        nonce: u32,
    ) -> Result<Filter, Error> {
        let mut bytes = vec![0; size];
        let mut group = BloomGroup::new(
            &mut bytes,
            BlockType(kind),
            16,
            raw,
            nonce,
            NativeEndian::native(),
        )?;
        // The selected port supplies this already-known state. This case does
        // not assert a native serialized-filter sizing profile.
        if let Some(key) = self.known {
            group.test_and_set(&key);
        }
        Filter::from_group(Some(&group))
    }
    fn filtered_reply(
        &mut self,
        requested: u32,
        candidate: ValidatedReply<'_>,
        filter: &mut Filter,
    ) -> Result<ReplyEvaluation, Error> {
        let key = candidate.input().query;
        let result = self.reply(requested, candidate)?;
        if let Some(mut group) = filter.bloom()
            && group.test_and_set(key)
        {
            Ok(ReplyEvaluation::Duplicate)
        } else {
            Ok(result)
        }
    }
}
struct FixedEntropy;
impl Entropy for FixedEntropy {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
        output.fill(0);
        Ok(())
    }
}
fn hello(peer: [u8; 32], expiration: u64) -> [u8; 104] {
    let mut bytes = [0; 104];
    bytes[..32].copy_from_slice(&peer);
    bytes[96..].copy_from_slice(&expiration.to_be_bytes());
    bytes
}
fn owner(instance: &mut Instance) -> Result<NetworkOwner<'_>, Error> {
    owner_with_limits(instance, gnunet_dht::network::Limits::default())
}

fn owner_with_limits(
    instance: &mut Instance,
    network: gnunet_dht::network::Limits,
) -> Result<NetworkOwner<'_>, Error> {
    NetworkOwner::new(
        LocalOwner::new(
            instance,
            Limits {
                cache_records: 1,
                cache_bytes: 104,
                approximate_keys: 1,
                block_bytes: 104,
                ..Limits::default()
            },
        )?,
        [1; 32],
        network,
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )
}

#[test]
fn a_nonterminal_cache_reply_cannot_hide_the_only_forwarding_slot() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = owner_with_limits(
        &mut instance,
        gnunet_dht::network::Limits {
            output_frames: 1,
            ..gnunet_dht::network::Limits::default()
        },
    )?;
    let source = owner.connect_peer([2; 32])?;
    let neighbor = owner.connect_peer([3; 32])?;
    let mut blocks = Registry {
        valid: true,
        known: None,
    };
    owner.observe_local_hello(&hello([1; 32], 1_000), 10, &mut blocks)?;
    let target = peer_key(&[1; 32]);
    let request = get(13, &target, &[])?;
    owner.ingest_peer(source, &request, 10, &mut blocks, &mut FixedEntropy)?;

    let Some(Work::Send {
        job,
        kind: JobKind::Get,
        peer,
        frame,
        ..
    }) = owner.next_work()
    else {
        return Err(Error::NotReady);
    };
    let bytes = frame.to_vec()?;
    let forwarded = GetMessage::decode(&bytes)?;
    assert_eq!(peer, neighbor);
    assert_eq!(forwarded.key, &target);
    assert!(
        forwarded
            .result_filter
            .get(4..)
            .is_some_and(|bits| bits.iter().all(|&byte| byte == 0))
    );
    assert_eq!(owner.snapshot().jobs, 1);
    owner.admitted(job, neighbor)?;

    // The retained reverse route must not remember the discarded reply either.
    let retry = GetMessage {
        peer_bloom: &[255; 128],
        ..GetMessage::decode(&request)?
    };
    let mut request = vec![0; retry.encoded_len()?];
    retry.encode(&mut request)?;
    owner.ingest_peer(source, &request, 11, &mut blocks, &mut FixedEntropy)?;
    let Some(Work::Send {
        kind: JobKind::Result,
        peer,
        frame,
        ..
    }) = owner.next_work()
    else {
        return Err(Error::NotReady);
    };
    assert_eq!(peer, source);
    assert_eq!(
        ResultMessage::decode(&frame.to_vec()?)?.payload,
        hello([1; 32], 1_000)
    );
    Ok(())
}
fn get(kind: u32, key: &[u8; 64], filter: &[u8]) -> Result<Vec<u8>, Error> {
    let message = GetMessage {
        block_type: kind,
        options: RouteOptions::DEMULTIPLEX_EVERYWHERE | RouteOptions::FIND_APPROXIMATE,
        hop_count: 1,
        desired_replication_level: 1,
        peer_bloom: &[0; 128],
        key,
        result_filter: filter,
        extended_query: &[],
    };
    let mut wire = vec![0; message.encoded_len()?];
    message.encode(&mut wire)?;
    Ok(wire)
}
#[test]
fn full_cache_and_nearest_key_cannot_hide_newest_own_hello() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = owner(&mut instance)?;
    let peer = owner.connect_peer([2; 32])?;
    let mut blocks = Registry {
        valid: true,
        known: None,
    };
    let foreign = hello([3; 32], 5_000);
    owner.observe_hello(&foreign, 10, &mut blocks)?;
    let old = hello([1; 32], 1_000);
    owner.observe_local_hello(&old, 10, &mut blocks)?;
    let latest = hello([1; 32], 2_000);
    owner.observe_local_hello(&latest, 20, &mut blocks)?;
    assert_eq!(owner.local_snapshot().cache_records, 1);
    assert_eq!(owner.local_snapshot().cache_bytes, 104);
    assert_eq!(owner.local_snapshot().own_hello_bytes, 104);
    let target = peer_key(&[3; 32]);
    owner.ingest_peer(
        peer,
        &get(13, &target, &[])?,
        20,
        &mut blocks,
        &mut FixedEntropy,
    )?;
    let mut own = 0;
    let mut other = 0;
    for work in owner.work() {
        if let Work::Send {
            kind: JobKind::Result,
            frame,
            until,
            ..
        } = work
        {
            let bytes = frame.to_vec()?;
            let result = ResultMessage::decode(&bytes)?;
            assert_eq!(result.key, &target);
            if result.payload == latest {
                own += 1;
                assert_eq!(until, 2_000);
            }
            if result.payload == foreign {
                other += 1;
            }
        }
    }
    assert_eq!((own, other), (1, 1));
    // A false validation result cannot replace the retained genuine candidate.
    blocks.valid = false;
    assert_eq!(
        owner.observe_local_hello(&hello([1; 32], 3_000), 20, &mut blocks),
        Err(Error::Authentication)
    );
    blocks.valid = true;
    // An actual source may publish a changed announcement with a shorter
    // validity bound; that is still the latest local observation.
    let mut changed = hello([1; 32], 1_000);
    changed[32] = 9;
    owner.observe_local_hello(&changed, 20, &mut blocks)?;
    changed[32] = 10;
    owner.observe_local_hello(&changed, 20, &mut blocks)?;
    assert_eq!(
        owner.observe_local_hello(&foreign, 20, &mut blocks),
        Err(Error::Authentication)
    );
    // A later remote replay cannot overwrite it, even with longer expiration.
    owner.observe_hello(&latest, 20, &mut blocks)?;
    assert!(owner.work().any(|work| matches!(
        work,
        Work::Send {
            kind: JobKind::Result,
            frame,
            until: 2_000,
            ..
        } if frame.slices()[1] == latest
    )));
    let key = peer_key(&[1; 32]);
    owner.ingest_peer(
        peer,
        &get(13, &key, &[])?,
        20,
        &mut blocks,
        &mut FixedEntropy,
    )?;
    assert!(owner.work().any(|work| matches!(
        work,
        Work::Send {
            kind: JobKind::Result,
            frame,
            until: 1_000,
            ..
        } if frame.slices()[1] == changed
    )));
    owner.tick(1_001, &mut blocks, &mut FixedEntropy)?;
    assert_eq!(owner.local_snapshot().own_hello_bytes, 0);
    assert_eq!(owner.local_snapshot().cache_records, 1);
    owner.close();
    assert_eq!(owner.local_snapshot().own_hello_bytes, 0);
    Ok(())
}

#[test]
fn an_own_publication_does_not_reply_to_ordinary_local_gets() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = owner(&mut instance)?;
    let mut blocks = Registry {
        valid: true,
        known: None,
    };
    let client = owner.connect_client()?;
    let key = peer_key(&[1; 32]);
    let mut monitor = [0; ipc::MONITOR_LEN];
    ipc::Monitor {
        block_type: BlockType::DHT_HELLO.0,
        get: 0,
        get_response: 1,
        put: 0,
        key: Some(&key),
    }
    .encode(false, &mut monitor)?;
    owner.ingest_client(client, &monitor, 19, &mut blocks, &mut FixedEntropy)?;

    owner.observe_local_hello(&hello([1; 32], 100), 20, &mut blocks)?;
    assert!(owner.take_local_output().is_none());
    let message = ipc::Get {
        options: 0,
        replication: 1,
        block_type: BlockType::DHT_HELLO.0,
        key: &key,
        id: ipc::RequestId([7; 8]),
        extended_query: &[],
    };
    let mut wire = [0; ipc::GET_FIXED_LEN];
    message.encode(&mut wire)?;
    owner.ingest_client(client, &wire, 21, &mut blocks, &mut FixedEntropy)?;
    assert!(owner.take_local_output().is_none());
    owner.observe_local_hello(&hello([1; 32], 200), 22, &mut blocks)?;
    assert!(owner.take_local_output().is_none());
    assert_eq!(owner.local_snapshot().queries, 1);
    Ok(())
}
#[test]
fn original_hello_group_filters_self_and_any_uses_same_response_path() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = owner(&mut instance)?;
    let peer = owner.connect_peer([2; 32])?;
    let mut blocks = Registry {
        valid: true,
        known: None,
    };
    owner.observe_local_hello(&hello([1; 32], 2_000), 20, &mut blocks)?;
    let own_key = peer_key(&[1; 32]);
    let target = [0; 64];
    blocks.known = Some(own_key);
    owner.ingest_peer(
        peer,
        &get(13, &target, &[])?,
        20,
        &mut blocks,
        &mut FixedEntropy,
    )?;
    assert!(!owner.work().any(|w| matches!(
        w,
        Work::Send {
            kind: JobKind::Result,
            ..
        }
    )));
    owner.ingest_peer(
        peer,
        &get(0, &target, &[])?,
        20,
        &mut blocks,
        &mut FixedEntropy,
    )?;
    assert!(owner.work().any(|w| matches!(
        w,
        Work::Send {
            kind: JobKind::Result,
            ..
        }
    )));
    assert_eq!(owner.local_snapshot().cache_records, 0);
    owner.close();
    assert_eq!(owner.local_snapshot().own_hello_bytes, 0);
    Ok(())
}
