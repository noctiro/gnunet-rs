//! Resolve one signed record using the facade and caller-owned storage.

use gnunet::{
    crypto::gns::EdkeySecret,
    gns::{
        DnsPolicy, Error, Lookup, Mapping, Origin, Policy,
        fixed::{EffectKind, Instance, Resolver},
        select_start_zone,
    },
    gnscrypto::{Label, ZoneSecret},
    gnsrecord::{RecordData, RecordFlags, RecordSet, RecordType, serialize},
};

/// Resolve a signed local EDKEY record through the public GNS facade, returning
/// its derived cache key. Cancel a query before reusing its only slot.
pub fn exercise_gns(seed: [u8; 32], output: &mut [u8; 512]) -> Result<[u8; 64], Error> {
    let zone = ZoneSecret::Edkey(EdkeySecret::from_seed(seed));
    let start = select_start_zone(
        "é.gns.alt",
        &[Mapping {
            suffix: "gns.alt",
            zone: zone.public_key(),
        }],
    )?;

    let mut scalars = ['\0'; 16];
    let mut text = [0; 32];
    let label = Label::normalize("e\u{301}", &mut scalars, &mut text)?;
    let record = RecordData {
        expiration_time: 1_000_000,
        record_type: RecordType::A,
        flags: RecordFlags::NONE,
        data: &[192, 0, 2, 1],
    };
    let mut plaintext = [0; 64];
    let length = serialize(&[record], &mut plaintext)?;
    let block = zone.seal(label, record.expiration_time, &plaintext[..length], output)?;
    let key = block.query()?;

    let mut scope = Instance::<1, 0, 0, 0>::new();
    let mut resolver = Resolver::with_dns_policy(&mut scope, DnsPolicy::Deny);
    let request = Lookup {
        zone: start.zone,
        name: start.name,
        record_type: record.record_type,
        policy: Policy::LocalOnly,
        recursion_limit: 1,
    };
    let original = resolver.lookup(request)?;
    let expired = resolver.effect(original)?.ok_or(Error::NotReady)?.id;
    resolver.cancel(original)?;
    let current = resolver.lookup(request)?;
    if resolver.revoked(expired, false) != Err(Error::Stale) {
        return Err(Error::Malformed);
    }

    let check = resolver.effect(current)?.ok_or(Error::NotReady)?;
    if !matches!(check.kind, EffectKind::Revocation { zone } if zone == start.zone) {
        return Err(Error::Malformed);
    }
    resolver.revoked(check.id, false)?;
    let cache = resolver.effect(current)?.ok_or(Error::NotReady)?;
    if !matches!(cache.kind, EffectKind::Cache { key: requested } if requested == key) {
        return Err(Error::Malformed);
    }
    let mut reply = [0; 64];
    resolver.cached(
        cache.id,
        Some(block.as_bytes()),
        1,
        &mut plaintext,
        &mut reply,
    )?;
    let answer = resolver
        .outcome(current)?
        .ok_or(Error::NotReady)?
        .map_err(|_| Error::Malformed)?;
    if answer.records != 1 || answer.origin != Origin::Gns(start.zone) {
        return Err(Error::Malformed);
    }
    let records = RecordSet::parse(reply.get(..answer.bytes).ok_or(Error::Malformed)?, 1, 1)?;
    if records.iter().next().ok_or(Error::NotFound)?? != record {
        return Err(Error::Malformed);
    }
    resolver.cancel(current)?;
    Ok(key)
}

#[cfg(test)]
#[test]
fn signed_local_lookup_rejects_a_cancelled_receipt() -> Result<(), Error> {
    let _query = exercise_gns([1; 32], &mut [0; 512])?;
    Ok(())
}
