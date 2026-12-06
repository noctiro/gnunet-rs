use super::*;
use crate::auxiliary::dns::DnsLimits;
use gnunet_crypto::EddsaPrivateKey;
use gnunet_dns::class::{CHAOS, INTERNET};
use gnunet_gns::{Origin, RecordType};
use gnunet_service_runtime::clock::{ClockSample, ClockSubscription, SystemClock};
use gnunet_service_runtime::network::SocketPolicy;
use gnunet_types::AbsoluteTime;
use std::time::Duration;
use tokio::time::Instant;

const OWNER: &[u8] = b"\x07example\0";
const NOW: u64 = 200_000_000;
const ALGORITHM: u8 = 15; // Ed25519

struct Clock;
impl RuntimeClock for Clock {
    fn sample(&self) -> Result<ClockSample, Fault> {
        Ok(ClockSample {
            now: AbsoluteTime::from_micros(NOW),
            revision: 0,
        })
    }

    fn subscribe(&self) -> Result<Box<dyn ClockSubscription>, Fault> {
        SystemClock.subscribe()
    }
}

fn record(wire: &mut Vec<u8>, kind: Type, class: u16, ttl: u32, data: &[u8]) -> Result<(), Fault> {
    wire.extend_from_slice(OWNER);
    wire.extend_from_slice(&kind.0.to_be_bytes());
    wire.extend_from_slice(&class.to_be_bytes());
    wire.extend_from_slice(&ttl.to_be_bytes());
    wire.extend_from_slice(
        &u16::try_from(data.len())
            .map_err(|_| Fault::TooLarge)?
            .to_be_bytes(),
    );
    wire.extend_from_slice(data);
    Ok(())
}

fn signature(
    key: &EddsaPrivateKey,
    tag: u16,
    kind: Type,
    ttl: u32,
    data: &[u8],
) -> Result<Vec<u8>, Fault> {
    let mut prefix = Vec::new();
    prefix.extend_from_slice(&kind.0.to_be_bytes());
    prefix.extend_from_slice(&[ALGORITHM, 1]); // Owner has one label.
    prefix.extend_from_slice(&ttl.to_be_bytes());
    prefix.extend_from_slice(&300u32.to_be_bytes());
    prefix.extend_from_slice(&100u32.to_be_bytes());
    prefix.extend_from_slice(&tag.to_be_bytes());
    prefix.extend_from_slice(OWNER);
    let mut message = prefix.clone();
    record(&mut message, kind, INTERNET, ttl, data)?;
    prefix.extend_from_slice(key.sign_raw(&message).as_bytes());
    Ok(prefix)
}

fn packet(kind: Type, answers: u8) -> Vec<u8> {
    let mut wire = vec![0, 0, 0x84, 0, 0, 1, 0, answers, 0, 0, 0, 0];
    wire.extend_from_slice(OWNER);
    wire.extend_from_slice(&kind.0.to_be_bytes());
    wire.extend_from_slice(&INTERNET.to_be_bytes());
    wire
}

#[test]
fn signed_answers_transfer_original_payloads_only_after_verification()
-> Result<(), Box<dyn std::error::Error>> {
    let limits = Limits::default();
    let dns = RecursiveDns::new(
        Arc::new(Clock),
        &[],
        DnsLimits::default(),
        SocketPolicy::default(),
    )?;
    let bounds = Bounds::new(
        AbsoluteTime::from_micros(expires(NOW, 90)),
        Instant::now() + Duration::from_secs(5),
    )?;
    let run = Run::new(dns.shared, bounds);
    let budget = run.budget(1)?;
    let mut task = Task {
        run,
        limits,
        budget,
        crypto_left: Cell::new(limits.crypto_operations),
        denial_work: denial::Work::new(limits.denial_steps, limits.denial_hashes),
    };
    let key = EddsaPrivateKey::from_seed([29; 32]);
    let mut dnskey = vec![1, 1, 3, ALGORITHM];
    dnskey.extend_from_slice(key.public_key().as_bytes());
    let tag = core::Dnskey::parse(&dnskey)?.tag();
    let mut key_reply = packet(Type::DNSKEY, 2);
    record(&mut key_reply, Type::DNSKEY, INTERNET, 90, &dnskey)?;
    let sig = signature(&key, tag, Type::DNSKEY, 90, &dnskey)?;
    record(&mut key_reply, Type::RRSIG, INTERNET, 90, &sig)?;
    let keys = Keys {
        zone: OWNER.to_vec(),
        trust: Arc::new(AnchorData {
            records: vec![AnchorRecord::Dnskey(&dnskey)],
            expires: expires(NOW, 90),
        }),
        records: task.run.parse(&key_reply, NOW, true)?.answers,
    };
    let ip = [192, 0, 2, 1];
    let txt = b"\x02ab\x01c";
    let mut wire = packet(Type::ALL, 6);
    record(&mut wire, Type::A, INTERNET, 75, &ip)?;
    record(&mut wire, Type::TXT, INTERNET, 25, txt)?;
    record(&mut wire, Type::A, INTERNET, 75, &ip)?;
    record(&mut wire, Type::A, CHAOS, 1, &[192, 0, 2, 2])?;
    let ip_sig = signature(&key, tag, Type::A, 75, &ip)?;
    let txt_sig = signature(&key, tag, Type::TXT, 25, txt)?;
    record(&mut wire, Type::RRSIG, INTERNET, 75, &ip_sig)?;
    record(&mut wire, Type::RRSIG, INTERNET, 25, &txt_sig)?;
    let server = SocketAddr::from(([127, 0, 0, 1], 53));
    let alias_cap = expires(NOW, 40);
    let mut corrupted = wire.clone();
    *corrupted.last_mut().ok_or(Fault::Truncated)? ^= 1;
    let reply = task.run.parse(&corrupted, NOW, true)?;
    assert!(matches!(
        task.secure_decision(&keys, Fetched { reply, server }, OWNER, Type::ALL, alias_cap),
        Err(err) if err.reason() == Fault::Authentication
    ));

    let reply = task.run.parse(&wire, NOW, true)?;
    let ip_record = &reply.answers[0];
    let txt_record = &reply.answers[1];
    assert!(std::ptr::eq(
        ip_record.signing_data().ok_or(Fault::Malformed)?,
        ip_record.data.as_slice(),
    ));
    assert_eq!(txt_record.signing_data(), Some(txt.as_slice()));
    assert_eq!(txt_record.data, b"abc");
    let allocations = [0, 2, 1].map(|index| reply.answers[index].data.as_ptr());
    let Resolution::Answer(records) = task.secure_decision(
        &keys,
        Fetched { reply, server },
        OWNER,
        Type::ALL,
        alias_cap,
    )?
    else {
        return Err("expected authenticated records".into());
    };
    let expected = [
        (RecordType::A, ip.as_slice()),
        (RecordType::A, &ip),
        (RecordType::TXT, b"abc"),
    ];
    assert_eq!(records.len(), expected.len());
    for ((record, (kind, data)), allocation) in records.iter().zip(expected).zip(allocations) {
        assert_eq!(record.record_type, kind);
        assert_eq!(record.data, data);
        assert_eq!(record.data.as_ptr(), allocation);
        assert_eq!(record.expiration_time, expires(NOW, 25));
        assert_eq!(record.origin, Origin::Dns(server.ip()));
        assert_eq!(record.flags, RecordFlags::NONE);
    }
    Ok(())
}
