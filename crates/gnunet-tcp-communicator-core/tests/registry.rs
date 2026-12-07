//! Original scoped generation/cleanup and exact NAT address boundaries.
use core::{
    net::{IpAddr, Ipv4Addr},
    num::NonZeroUsize,
};
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_session_crypto::exchange::EcdheSecret;
use gnunet_tcp_communicator_core::{
    nat,
    registry::{
        Address, DirectAddress, NativeAddress, OutboundAddress, REVERSAL_US, Registry, Slot,
    },
    session::{
        Buffers, CIPHERTEXT_CAPACITY, CompletionSlot, Effect, Identity, Phase, Policy,
        REPLAY_CAPACITY, ReplaySlot, ResultKind, Scope, Session, Time,
    },
    wire,
};
use gnunet_types::{Entropy, Error};
struct NoEntropy;
impl Entropy for NoEntropy {
    fn fill(&mut self, _: &mut [u8]) -> Result<(), Error> {
        Err(Error::Entropy)
    }
}
fn policy() -> Result<Policy, Error> {
    let mut p = Policy::reference(NonZeroUsize::new(32).ok_or(Error::InvalidInput)?);
    p.max_backpressure = 1;
    Ok(p)
}
#[test]
fn bound_slots_are_atomic_and_generations_reject_cross_reuse_and_foreign_scope() -> Result<(), Error>
{
    let key = EddsaPrivateKey::from_seed([1; 32]);
    let ex = EcdheSecret::from_eddsa_seed([1; 32]);
    let (mut a_scope, mut b_scope) = (Scope::new(), Scope::new());
    let (mut a_slots, mut b_slots) = ([Slot::new()], [Slot::new()]);
    let (mut a, mut b) = (
        Registry::new(&mut a_scope, &mut a_slots),
        Registry::new(&mut b_scope, &mut b_slots),
    );
    let peer = NativeAddress::new(([127, 0, 0, 1], 1234).into())?;
    let id = a.accepted(&peer)?;
    let foreign = b.accepted(&peer)?;
    assert_ne!(id, foreign);
    assert_eq!(a.session(foreign).map(|_| ()), Err(Error::Stale));
    assert_eq!(a.occupied(), 1);
    assert_eq!(
        a.accepted(&NativeAddress::new(([127, 0, 0, 1], 1235).into())?),
        Err(Error::Capacity)
    );
    assert_eq!(a.address(id)?, b"tcp-127.0.0.1:1234");
    let (mut rx, mut tx) = (vec![0; wire::MAX_RECORD], vec![0; CIPHERTEXT_CAPACITY]);
    let mut callbacks = [CompletionSlot::default()];
    let mut replay = [const { ReplaySlot::new() }; REPLAY_CAPACITY];
    let mut random = NoEntropy;
    let s = Session::managed(
        a.session(id)?,
        Identity::new(&key, &ex)?,
        Buffers::borrowed(&mut rx, &mut tx, &mut callbacks, &mut replay),
        policy()?,
        Time { now: 0, signed: 0 },
        &mut random,
    )
    .map_err(|r| r.reason)?;
    let mut s = s;
    assert_eq!(a.failed(id), Err(Error::Conflict));
    assert_eq!(a.retire(&s), Err(Error::WouldBlock));
    s.native_lost();
    let old = s.next_effect()?.ok_or(Error::NotReady)?;
    assert!(matches!(s.effect(old)?, Effect::Close));
    s.acknowledge(
        old,
        ResultKind::Success,
        Time { now: 1, signed: 1 },
        &mut random,
    )?;
    a.retire(&s)?;
    let storage = s.into_buffers().map_err(|r| r.reason)?;
    let new = a.accepted(&peer)?;
    assert_ne!(new, id);
    assert_eq!(a.address(id), Err(Error::Stale));
    let mut next = Session::managed(
        a.session(new)?,
        Identity::new(&key, &ex)?,
        storage,
        policy()?,
        Time { now: 2, signed: 2 },
        &mut random,
    )
    .map_err(|r| r.reason)?;
    next.native_lost();
    let close = next.next_effect()?.ok_or(Error::NotReady)?;
    assert_ne!(close, old);
    assert_eq!(
        next.acknowledge(
            old,
            ResultKind::Success,
            Time { now: 3, signed: 3 },
            &mut random
        ),
        Err(Error::Stale)
    );
    next.acknowledge(
        close,
        ResultKind::Success,
        Time { now: 3, signed: 3 },
        &mut random,
    )?;
    assert_eq!(next.phase(), Phase::Closed);
    a.retire(&next)?;
    Ok(())
}
#[test]
fn failed_constructor_returns_every_original_buffer_without_mutating_sentinels() -> Result<(), Error>
{
    for receive_len in [wire::MAX_RECORD - 1, wire::MAX_RECORD] {
        check_constructor_recovers_backing(receive_len)?;
    }
    Ok(())
}

fn check_constructor_recovers_backing(receive_len: usize) -> Result<(), Error> {
    let key = EddsaPrivateKey::from_seed([1; 32]);
    let ex = EcdheSecret::from_eddsa_seed([1; 32]);
    let remote = EddsaPrivateKey::from_seed([2; 32]);
    let mut scope = Scope::new();
    let mut slots = [Slot::new()];
    let mut registry = Registry::new(&mut scope, &mut slots);
    let id = registry.outbound(
        remote.public_key(),
        OutboundAddress::parse(b"tcp-127.0.0.1:80")?,
    )?;
    assert_eq!(registry.session(id).map(|_| ()), Err(Error::NotReady));
    registry.connected(id)?;
    let (mut rx, mut tx) = (vec![0xa5; receive_len], vec![0xb6; CIPHERTEXT_CAPACITY]);
    let mut callbacks = [CompletionSlot::default()];
    let mut replay = [const { ReplaySlot::new() }; REPLAY_CAPACITY - 1];
    let rejected = Session::managed(
        registry.session(id)?,
        Identity::new(&key, &ex)?,
        Buffers::borrowed(&mut rx, &mut tx, &mut callbacks, &mut replay),
        policy()?,
        Time { now: 0, signed: 0 },
        &mut NoEntropy,
    )
    .err()
    .ok_or(Error::Conflict)?;
    assert_eq!(rejected.reason, Error::Capacity);
    let (admission, backing) = rejected.value;
    let mut policy = policy()?;
    policy.max_replay_operations = REPLAY_CAPACITY - 1;
    let admission = {
        let rejected = match Session::managed(
            admission,
            Identity::new(&key, &ex)?,
            backing,
            policy,
            Time { now: 0, signed: 0 },
            &mut NoEntropy,
        ) {
            Err(rejected) => rejected,
            Ok(_) => return Err(Error::Conflict),
        };
        assert_eq!(
            rejected.reason,
            if receive_len == wire::MAX_RECORD {
                Error::Entropy
            } else {
                Error::Capacity
            }
        );
        rejected.value.0
    };
    assert_eq!(registry.session(id).map(|_| ()), Err(Error::NotReady));
    registry.cancel(admission).map_err(|r| r.reason)?;
    assert_eq!(registry.occupied(), 0);
    assert!(rx.iter().all(|x| *x == 0xa5));
    assert!(tx.iter().all(|x| *x == 0xb6));
    Ok(())
}
#[test]
fn source_nat_wait_uses_ip_and_peer_and_original_admission_deadline() -> Result<(), Error> {
    let a = EddsaPrivateKey::from_seed([1; 32]).public_key();
    let b = EddsaPrivateKey::from_seed([2; 32]).public_key();
    let mut scope = Scope::new();
    let mut slots = [Slot::new(), Slot::new()];
    let mut r = Registry::new(&mut scope, &mut slots);
    let destination = OutboundAddress::parse(b"tcp-127.0.0.1:0")?;
    let id = r.outbound(a, destination)?;
    assert_eq!(r.expire(u64::MAX), None);
    r.reversal_admitted(id, 123)?;
    assert_eq!(
        r.outbound(a, OutboundAddress::parse(b"tcp-127.0.0.1:0000")?),
        Err(Error::Conflict)
    );
    let id_b = r.outbound(b, destination)?;
    assert_eq!(
        r.reversed(b, "127.0.0.1".parse().map_err(|_| Error::InvalidInput)?),
        Err(Error::NotFound)
    );
    assert_eq!(r.expire(123 + REVERSAL_US - 1), None);
    assert_eq!(r.expire(123 + REVERSAL_US), Some(id));
    assert_eq!(r.session(id).map(|_| ()), Err(Error::Stale));
    assert_eq!(
        r.reversal_admitted(id_b, u64::MAX - 1),
        Err(Error::Overflow)
    );
    // Refusing an unrepresentable finite bound cannot manufacture a waiting
    // request with an infinite timeout or consume its original planned intent.
    r.reversal_planned(id_b)?;
    assert_eq!(r.expire(u64::MAX - 1), None);
    assert_eq!(r.expire(u64::MAX), None);
    r.failed(id_b)?;
    Ok(())
}

fn retire_and_reuse_registry_slots(mut registry: Registry<'_>) -> Result<(), Error> {
    let peer = EddsaPrivateKey::from_seed([5; 32]).public_key();
    let left = OutboundAddress::parse(b"tcp-127.0.0.1:0")?;
    let right = OutboundAddress::parse(b"tcp-127.0.0.2:0")?;
    let connection = NativeAddress::new(([127, 0, 0, 1], 10001).into())?;
    assert_eq!(registry.occupied(), 0);
    assert_eq!(registry.pending_reversals(), 0);

    let original = registry.accepted(&connection)?;
    let expire = registry.outbound(peer, left)?;
    let reverse = registry.outbound(peer, right)?;
    registry.reversal_admitted(expire, 1)?;
    assert_eq!(registry.accepted(&connection), Err(Error::Capacity));
    assert_eq!(registry.occupied(), 3);
    assert_eq!(registry.pending_reversals(), 2);

    assert_eq!(registry.expire(1 + REVERSAL_US), Some(expire));
    let replacement = registry.accepted(&connection)?;
    assert_ne!(replacement, expire);
    assert_eq!(registry.cancel_reversal(expire), Err(Error::Stale));
    assert_eq!(registry.pending_reversals(), 1);
    registry.reversal_admitted(reverse, 2 + REVERSAL_US)?;
    assert_eq!(
        registry.reversed(peer, core::net::Ipv4Addr::new(127, 0, 0, 2).into())?,
        reverse
    );
    assert_eq!(registry.occupied(), 3);
    assert_eq!(registry.pending_reversals(), 0);

    registry.failed(reverse)?;
    let cancel = registry.outbound(peer, left)?;
    assert_eq!(registry.cancel_reversals(), 1);
    assert_eq!(registry.target(cancel), Err(Error::Stale));
    assert_eq!(registry.occupied(), 2);
    assert_eq!(registry.address(original)?, connection.as_bytes());
    assert_eq!(registry.address(replacement)?, connection.as_bytes());
    registry.failed(original)?;
    registry.failed(replacement)?;
    assert_eq!(registry.occupied(), 0);
    Ok(())
}

#[test]
fn registry_reuses_retired_slots_without_freeing_live_connections() -> Result<(), Error> {
    let mut slots = [Slot::new(), Slot::new(), Slot::new()];
    let mut old_scope = Scope::new();
    let peer = EddsaPrivateKey::from_seed([7; 32]).public_key();
    // A new registry can take storage from a different scope without scanning it.
    let _old = Registry::new(&mut old_scope, &mut slots)
        .outbound(peer, OutboundAddress::parse(b"tcp-127.0.0.1:0")?)?;

    let mut scope = Scope::new();
    retire_and_reuse_registry_slots(Registry::new(&mut scope, &mut slots))?;
    #[cfg(feature = "alloc")]
    retire_and_reuse_registry_slots(Registry::owned(&mut Scope::new(), 3)?)?;
    Ok(())
}

#[test]
fn defined_source_port_conversion_does_not_invent_dns() -> Result<(), Error> {
    for (text, port) in [
        (b"tcp-127.0.0.1:00000000080".as_slice(), 80),
        (b"tcp-127.0.0.1: +80 \t", 80),
        (b"tcp-127.0.0.1:70000", 0),
        (b"tcp-127.0.0.1:garbage", 0),
        (b"tcp-127.0.0.1", 0),
    ] {
        assert_eq!(Address::parse(text)?.socket().port(), port);
    }
    assert_eq!(
        Address::parse(b"tcp-127.0.0.1:4294967296"),
        Err(Error::Overflow)
    );
    assert!(Address::parse(b"tcp-public.invalid:80").is_err());
    assert!(Address::parse(b"tcp-[::1]:80")?.socket().is_ipv6());
    Ok(())
}

#[test]
fn both_families_reserve_the_same_direct_operation() -> Result<(), Error> {
    let peer = EddsaPrivateKey::from_seed([1; 32]).public_key();
    let (mut scope, mut slots) = (Scope::new(), [Slot::new()]);
    let mut registry = Registry::new(&mut scope, &mut slots);
    for raw in [
        b"tcp-127.0.0.1: +80".as_slice(),
        b"tcp-[::1]: +80",
        b"tcp-[fe80::1]:80",
    ] {
        let direct = DirectAddress::parse(raw)?;
        let id = registry.outbound(peer, OutboundAddress::Direct(direct))?;
        assert_eq!(registry.numeric_address(id)?, direct.socket());
        assert_eq!(registry.address(id)?, raw);
        registry.connected(id)?;
        let admission = registry.session(id)?;
        registry.cancel(admission).map_err(|r| r.reason)?;
    }
    assert!(matches!(
        OutboundAddress::parse(b"tcp-127.0.0.1:0"),
        Ok(OutboundAddress::Reverse(_))
    ));
    assert!(matches!(
        OutboundAddress::parse(b"tcp-[::1]:0"),
        Err(Error::InvalidInput)
    ));
    assert!(matches!(
        OutboundAddress::parse(b"tcp-[fe80::1%7]:80"),
        Err(Error::InvalidInput)
    ));
    Ok(())
}

#[test]
fn direct_dial_aliases_share_one_live_slot_per_peer_and_port() -> Result<(), Error> {
    let peer = EddsaPrivateKey::from_seed([1; 32]).public_key();
    let other = EddsaPrivateKey::from_seed([2; 32]).public_key();
    let mut scope = Scope::new();
    let mut slots = [const { Slot::new() }; 4];
    let mut registry = Registry::new(&mut scope, &mut slots);
    registry.outbound(peer, OutboundAddress::parse(b"tcp-192.0.2.1:0")?)?;

    let raw = b"tcp-[::ffff:192.0.2.1]:2086";
    let id = registry.outbound(peer, OutboundAddress::parse(raw)?)?;
    let ipv4 = OutboundAddress::parse(b"tcp-192.0.2.1:2086")?;
    assert_eq!(registry.outbound(peer, ipv4), Err(Error::Conflict));
    registry.connected(id)?;
    assert_eq!(
        registry.outbound(peer, OutboundAddress::parse(b"tcp-192.0.2.1:02086")?),
        Err(Error::Conflict)
    );
    assert_eq!(registry.occupied(), 2);
    assert_eq!(registry.address(id)?, raw);
    assert!(registry.numeric_address(id)?.is_ipv6());

    registry.outbound(peer, OutboundAddress::parse(b"tcp-192.0.2.1:2087")?)?;
    registry.outbound(other, ipv4)?;
    assert_eq!(registry.occupied(), 4);
    registry.failed(id)?;
    registry.outbound(peer, ipv4)?;
    Ok(())
}

#[test]
fn nonunicast_targets_cannot_select_tcp_connect_or_reversal() {
    for raw in [
        b"tcp-0.0.0.0:2086".as_slice(),
        b"tcp-0.0.0.0:0",
        b"tcp-239.0.0.1:2086",
        b"tcp-239.0.0.1:0",
        b"tcp-255.255.255.255:2086",
        b"tcp-255.255.255.255:0",
        b"tcp-[::]:2086",
        b"tcp-[ff02::1]:2086",
        b"tcp-[::ffff:0.0.0.0]:2086",
        b"tcp-[::ffff:239.0.0.1]:2086",
        b"tcp-[::ffff:255.255.255.255]:2086",
    ] {
        assert!(matches!(
            OutboundAddress::parse(raw),
            Err(Error::InvalidInput)
        ));
    }
}

#[test]
fn valid_mapped_tcp_destination_keeps_its_native_family_and_wire_spelling() -> Result<(), Error> {
    let raw = b"tcp-[::ffff:192.0.2.1]:2086";
    let direct = DirectAddress::parse(raw)?;
    assert!(direct.socket().is_ipv6());
    assert_eq!(
        direct.socket().ip().to_canonical(),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
    );
    assert_eq!(direct.as_bytes(), raw);
    assert!(matches!(
        OutboundAddress::parse(b"tcp-[::ffff:192.0.2.1]:0"),
        Err(Error::InvalidInput)
    ));
    Ok(())
}

#[test]
fn accepted_ipv6_keeps_the_local_zone_out_of_the_wire_address() -> Result<(), Error> {
    let mut scope = Scope::new();
    let mut slots = [Slot::new()];
    let mut registry = Registry::new(&mut scope, &mut slots);
    let socket = "[fe80::1%7]:2086"
        .parse()
        .map_err(|_| Error::InvalidInput)?;
    let peer = NativeAddress::new(socket)?;
    let id = registry.accepted(&peer)?;
    let wire = registry.address(id)?;
    assert_eq!(wire, b"tcp-[fe80::1]:2086");
    assert_eq!(registry.numeric_address(id)?, socket);
    let unscoped = "[fe80::1]:2086".parse().map_err(|_| Error::InvalidInput)?;
    assert_eq!(DirectAddress::parse(wire)?.socket(), unscoped);
    Ok(())
}
#[test]
fn exact_native_profiles_and_typed_probe_preserve_fragmented_handshake() -> Result<(), Error> {
    for profile in [nat::Profile::Darwin, nat::Profile::Linux] {
        for text in ["127.0.0.1:80", "[::1]:443"] {
            let s = text.parse().map_err(|_| Error::InvalidInput)?;
            let mut raw = [0; 28];
            let n = nat::address(profile, s, &mut raw)?;
            let view = nat::Native::parse(profile, &raw[..n])?;
            assert_eq!(view.socket(), s);
            assert_eq!(view.bytes(), &raw[..n]);
            let mut message = [0; 128];
            let size = nat::register(&[view], &mut message)?;
            assert_eq!(&message[4..6], &[3, 6]);
            assert_eq!(size, 10 + n + b"communicator-tcp\0".len());
        }
    }
    let mut reader = nat::Reader::new();
    let mut handshake = [0x5a; 168];
    handshake[0] = 1;
    assert_eq!(reader.push(&handshake[..36]), 36);
    assert!(!reader.complete());
    assert_eq!(reader.push(&handshake[36..]), 132);
    assert_eq!(reader.view()?, nat::Preamble::Handshake(&handshake));
    let peer = EddsaPrivateKey::from_seed([7; 32]).public_key();
    let mut bytes = [0; 36];
    nat::probe(peer, &mut bytes)?;
    let mut reader = nat::Reader::new();
    for b in bytes {
        assert_eq!(reader.push(&[b]), 1);
    }
    assert_eq!(reader.view()?, nat::Preamble::Probe(peer));
    Ok(())
}
