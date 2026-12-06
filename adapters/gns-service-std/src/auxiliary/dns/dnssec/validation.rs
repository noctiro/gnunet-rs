//! Signature and denial verification under one reply's authenticated zone.
use super::{Error, Keys, OwnedRecord, Reply, Run, Task};
use crate::auxiliary::dns::zeroes;
use gnunet_dns::{
    Name, Type,
    dnssec::{self as core, Rrset, Scratch, TrustedKeys, Validated, crypto::Backend, denial},
};
use gnunet_types::Error as Fault;
use std::cell::Cell;

const INTERNET_CLASS: u16 = 1;

// Actual verification calls are guarded independently of network polling. A
// synchronous backend call cannot be forcibly interrupted; its result is checked
// against the original native bound before any trust/result is published.
struct Guard<'a> {
    run: &'a Run,
    left: &'a Cell<usize>,
    backend: Backend,
}
impl Guard<'_> {
    fn before(&self) -> Result<(), Fault> {
        self.run
            .now(self.run.bounds.until())
            .map_err(|error| error.reason())?;
        let left = self.left.get().checked_sub(1).ok_or(Fault::Capacity)?;
        self.left.set(left);
        Ok(())
    }
    fn after(&self) -> Result<(), Fault> {
        self.run
            .now(self.run.bounds.until())
            .map(|_| ())
            .map_err(|error| error.reason())
    }
}
impl core::Crypto for Guard<'_> {
    fn supports_signature(&self, algorithm: u8) -> bool {
        self.backend.supports_signature(algorithm)
    }

    fn supports_digest(&self, algorithm: u8) -> bool {
        self.backend.supports_digest(algorithm)
    }

    fn verify(
        &self,
        algorithm: u8,
        key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Fault> {
        self.before()?;
        self.backend.verify(algorithm, key, message, signature)?;
        self.after()
    }
    fn digest(&self, algorithm: u8, parts: &[&[u8]], output: &mut [u8]) -> Result<usize, Fault> {
        self.before()?;
        let size = self.backend.digest(algorithm, parts, output)?;
        self.after()?;
        Ok(size)
    }
}
impl denial::Sha1 for Guard<'_> {
    fn hash(&mut self, input: &[u8], output: &mut [u8; 20]) -> Result<(), Fault> {
        self.before()?;
        self.backend.hash(input, output)?;
        self.after()
    }
}

pub(super) struct Group<'a> {
    pub(super) owner: &'a [u8],
    pub(super) kind: u16,
    ttl: u32,
    pub(super) records: Vec<&'a [u8]>,
}
impl Group<'_> {
    fn set(&self) -> Result<Rrset<'_>, Error> {
        Ok(Rrset {
            owner: Name::from_wire(self.owner)?,
            kind: self.kind,
            class: INTERNET_CLASS,
            ttl: self.ttl,
            records: &self.records,
        })
    }
}
fn groups<'a>(
    records: impl Iterator<Item = &'a OwnedRecord>,
    now: u64,
    maximum: usize,
) -> Result<Vec<Group<'a>>, Error> {
    let mut groups: Vec<Group<'a>> = Vec::new();
    for record in records {
        if record.class != INTERNET_CLASS || record.kind == Type::OPT.0 {
            continue;
        }
        let data = record.signing_data().ok_or(Fault::Malformed)?;
        if let Some(group) = groups
            .iter_mut()
            .find(|group| group.owner == record.name && group.kind == record.kind)
        {
            group.ttl = group.ttl.min(ttl(record.expiration, now));
            if !group.records.contains(&data) {
                group.records.try_reserve(1).map_err(Error::allocation)?;
                group.records.push(data);
            }
        } else {
            if groups.len() == maximum {
                return Err(Fault::Capacity.into());
            }
            let mut values = Vec::new();
            values.try_reserve_exact(1).map_err(Error::allocation)?;
            values.push(data);
            groups.try_reserve(1).map_err(Error::allocation)?;
            groups.push(Group {
                owner: &record.name,
                kind: record.kind,
                ttl: ttl(record.expiration, now),
                records: values,
            });
        }
    }
    Ok(groups)
}
pub(super) fn find<'g, 'a>(
    groups: &'g [Group<'a>],
    owner: &[u8],
    kind: u16,
) -> Option<&'g Group<'a>> {
    groups
        .iter()
        .find(|group| group.owner == owner && group.kind == kind)
}
struct Workspace {
    message: Vec<u8>,
    order: Vec<usize>,
}
impl Workspace {
    fn new<'g, 'a: 'g>(
        groups: impl Iterator<Item = &'g Group<'a>>,
        maximum: usize,
    ) -> Result<Self, Error> {
        let mut message = 0usize;
        let mut count = 0;
        for group in groups {
            let mut bytes = 273usize; // longest actual DNS-width RRSIG prefix
            for data in &group.records {
                bytes = bytes
                    .checked_add(group.owner.len() + 10)
                    .and_then(|bytes| bytes.checked_add(data.len()))
                    .ok_or(Fault::Overflow)?;
            }
            message = message.max(bytes);
            count = count.max(group.records.len());
        }
        if message > maximum {
            return Err(Fault::Capacity.into());
        }
        let mut order = Vec::new();
        order.try_reserve_exact(count).map_err(Error::allocation)?;
        order.resize(count, 0);
        Ok(Self {
            message: zeroes(message)?,
            order,
        })
    }
    fn scratch(&mut self) -> Scratch<'_> {
        Scratch {
            message: &mut self.message,
            order: &mut self.order,
        }
    }
}

/// Exists only while the authenticated key and reply groups are borrowed.
pub(super) struct Validation<'records, 'operation> {
    trusted: TrustedKeys<'records>,
    pub(super) groups: &'records [Group<'records>],
    pub(super) now: u64,
    workspace: Workspace,
    backend: Guard<'operation>,
    work: &'operation mut denial::Work,
    denial_limits: denial::Limits,
}

impl Task {
    pub(super) fn validate<T>(
        &mut self,
        keys: &Keys<'_>,
        reply: Option<&Reply>,
        action: impl FnOnce(&mut Validation<'_, '_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let run = &self.run;
        let now = run.now(run.bounds.until())?.as_micros();
        if now >= keys.trust.expires {
            return Err(Fault::Deadline.into());
        }
        let mut key_groups = groups(keys.records.iter(), now, run.shared.limits.records)?;
        let key_index = key_groups
            .iter()
            .position(|group| group.owner == keys.zone && group.kind == Type::DNSKEY.0)
            .ok_or(Fault::Authentication)?;
        key_groups[key_index].ttl = key_groups[key_index].ttl.min(ttl(keys.trust.expires, now));
        let keys_set = &key_groups[key_index];
        let key_signatures =
            find(&key_groups, &keys.zone, Type::RRSIG.0).ok_or(Fault::Authentication)?;
        let groups = match reply {
            Some(reply) => groups(
                reply.answers.iter().chain(&reply.authority),
                now,
                run.shared.limits.records,
            )?,
            None => Vec::new(),
        };
        let mut workspace =
            Workspace::new(key_groups.iter().chain(&groups), self.limits.scratch_bytes)?;
        let backend = Guard {
            run,
            left: &self.crypto_left,
            backend: Backend,
        };
        let mut anchors = Vec::new();
        anchors
            .try_reserve_exact(keys.trust.records.len())
            .map_err(Error::allocation)?;
        anchors.extend(keys.trust.records.iter().map(super::AnchorRecord::borrow));
        run.native(run.bounds.hard())?;
        let trusted = core::trust_dnskeys_with_anchors(
            Name::from_wire(&keys.zone)?,
            &anchors,
            keys_set.set()?,
            key_signatures.set()?,
            serial(now),
            &backend,
            &mut workspace.scratch(),
        )?;
        let after = run.now(run.bounds.until())?.as_micros();
        age(serial(now), serial(after), trusted.ttl())?;
        let result = action(&mut Validation {
            trusted,
            groups: &groups,
            now,
            workspace,
            backend,
            work: &mut self.denial_work,
            denial_limits: denial::Limits {
                maximum_rrsets: groups.len(),
                maximum_records: groups.len(),
                maximum_rdata_bytes: usize::from(u16::MAX),
                maximum_iterations: self.limits.nsec3_iterations,
            },
        })?;
        run.now(run.bounds.until())?;
        Ok(result)
    }
}

impl<'records> Validation<'records, '_> {
    pub(super) fn verify(
        &mut self,
        group: &'records Group<'records>,
    ) -> Result<Validated<'records>, Error> {
        let signatures =
            find(self.groups, group.owner, Type::RRSIG.0).ok_or(Fault::Authentication)?;
        let run = self.backend.run;
        let actual = run.now(run.bounds.until())?.as_micros();
        let checked = core::verify_rrset(
            self.trusted,
            group.set()?,
            signatures.set()?,
            serial(actual),
            &self.backend,
            &mut self.workspace.scratch(),
        )?;
        let after = run.now(run.bounds.until())?.as_micros();
        age(serial(actual), serial(after), checked.ttl())?;
        Ok(checked)
    }

    fn denial_sets(&mut self) -> Result<Vec<Validated<'records>>, Error> {
        let groups = self.groups;
        let sets = || {
            groups
                .iter()
                .filter(|group| matches!(Type(group.kind), Type::NSEC | Type::NSEC3))
        };
        let mut records = Vec::new();
        records
            .try_reserve_exact(sets().count())
            .map_err(Error::allocation)?;
        for group in sets() {
            records.push(self.verify(group)?);
        }
        Ok(records)
    }

    fn evidence<'a, 'v>(
        &mut self,
        sets: &'v [Validated<'a>],
    ) -> Result<denial::Evidence<'a, 'v>, Error>
    where
        'records: 'a,
    {
        Ok(denial::Evidence::new(
            self.trusted.zone(),
            INTERNET_CLASS,
            sets,
            self.denial_limits,
            self.work,
        )?)
    }

    pub(super) fn positive_ttl(&mut self, group: &'records Group<'records>) -> Result<u32, Error> {
        let checked = self.verify(group)?;
        if !checked.wildcard() {
            return Ok(checked.ttl());
        }
        let records = self.denial_sets()?;
        let evidence = self.evidence(&records)?;
        let set = checked.set();
        let proof = denial::positive_wildcard(
            denial::Question {
                name: set.owner,
                kind: set.kind,
                class: set.class,
            },
            &checked,
            &evidence,
            &mut self.backend,
            self.work,
        )?;
        if proof.security() != denial::Security::Secure {
            return Err(Fault::Authentication.into());
        }
        Ok(checked.ttl().min(proof.ttl()))
    }

    pub(super) fn prove_negative<'a>(
        &mut self,
        name: &'a [u8],
        kind: u16,
        nxdomain: bool,
    ) -> Result<denial::Proof<'a>, Error>
    where
        'records: 'a,
    {
        let proofs = self.denial_sets()?;
        let evidence = self.evidence(&proofs)?;
        let question = denial::Question {
            name: Name::from_wire(name)?,
            kind,
            class: INTERNET_CLASS,
        };
        if nxdomain {
            Ok(denial::prove_nxdomain(
                question,
                &evidence,
                &mut self.backend,
                self.work,
            )?)
        } else {
            Ok(denial::prove_nodata(
                question,
                &evidence,
                &mut self.backend,
                self.work,
            )?)
        }
    }
}

fn ttl(expires: u64, now: u64) -> u32 {
    u32::try_from(expires.saturating_sub(now) / 1_000_000).unwrap_or(u32::MAX)
}
fn serial(now: u64) -> u32 {
    (now / 1_000_000) as u32
}
fn age(before: u32, after: u32, lifetime: u32) -> Result<(), Error> {
    let elapsed = after.wrapping_sub(before);
    if elapsed >= 0x8000_0000 || elapsed > lifetime {
        return Err(Fault::Deadline.into());
    }
    Ok(())
}
