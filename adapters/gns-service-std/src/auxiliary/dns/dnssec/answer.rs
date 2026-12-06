//! Authenticate DNS replies and transfer their payloads to the GNS result.

use super::super::{Decision, canonical};
use super::validation::find;
use super::{
    Error, Fault, Fetched, Keys, OwnedRecord, Reply, Task, copy_slice, denial, expires, suffix,
};
use gnunet_dns::{Type, class::INTERNET};
use gnunet_gns::{Origin, Record, RecordFlags, RecordType};
use std::net::SocketAddr;

pub(super) enum Resolution<A> {
    Answer(A),
    Alias { target: Vec<u8>, expires: u64 },
    Negative,
}
enum VerifiedAnswer {
    Records { indices: Vec<usize>, expires: u64 },
    Synthesized(Answer),
}
struct Answer {
    kind: u16,
    expiration: u64,
    data: Vec<u8>,
}
impl From<OwnedRecord> for Answer {
    fn from(record: OwnedRecord) -> Self {
        Self {
            kind: record.kind,
            expiration: record.expiration,
            data: record.data,
        }
    }
}

impl Task {
    pub(super) fn insecure_decision(
        &self,
        fetched: Fetched,
        name: &[u8],
        wanted: u16,
        zone: &[u8],
        cap: u64,
    ) -> Result<Resolution<Vec<Record>>, Error> {
        let Fetched { reply, server } = fetched;
        let code = reply.code;
        match self.run.decision(reply, name, wanted, zone)? {
            Decision::Answer(records) => Ok(Resolution::Answer(self.convert(
                records.into_iter().map(Answer::from),
                server,
                cap,
            )?)),
            Decision::Negative => Ok(Resolution::Negative),
            Decision::Alias(target, expiration) if code == 0 => Ok(Resolution::Alias {
                target,
                expires: expiration.min(cap),
            }),
            Decision::Referral { .. } | Decision::Lame | Decision::Alias(..) => {
                Err(Fault::Authentication.into())
            }
        }
    }

    pub(super) fn secure_decision(
        &mut self,
        keys: &Keys<'_>,
        fetched: Fetched,
        name: &[u8],
        wanted: Type,
        alias_cap: u64,
    ) -> Result<Resolution<Vec<Record>>, Error> {
        let Fetched { mut reply, server } = fetched;
        // The selection belongs to this reply. Transfer payloads only after
        // validation and its final deadline check have both succeeded.
        match self.authenticate_reply(keys, &reply, name, wanted)? {
            Resolution::Answer(VerifiedAnswer::Records { indices, expires }) => {
                let records = indices.into_iter().map(|index| {
                    let record = &mut reply.answers[index];
                    Answer {
                        kind: record.kind,
                        expiration: record.expiration,
                        data: std::mem::take(&mut record.data),
                    }
                });
                Ok(Resolution::Answer(self.convert(
                    records,
                    server,
                    alias_cap.min(expires),
                )?))
            }
            Resolution::Answer(VerifiedAnswer::Synthesized(answer)) => Ok(Resolution::Answer(
                self.convert(std::iter::once(answer), server, alias_cap)?,
            )),
            Resolution::Alias { target, expires } => Ok(Resolution::Alias { target, expires }),
            Resolution::Negative => Ok(Resolution::Negative),
        }
    }

    fn authenticate_reply(
        &mut self,
        keys: &Keys<'_>,
        reply: &Reply,
        name: &[u8],
        wanted: Type,
    ) -> Result<Resolution<VerifiedAnswer>, Error> {
        self.validate(keys, Some(reply), |validation| {
            let (groups, now) = (validation.groups, validation.now);
            if !matches!(reply.code, 0 | 3) {
                return Err(Error::response_code(reply.code));
            }
            // A DNAME-generated CNAME has no independent RRSIG (RFC 4035
            // 4.8). Authenticate the DNAME first and bind the exact suffix
            // substitution; never require or fabricate a CNAME signature.
            if let Some(dname) = reply
                .answers
                .iter()
                .filter(|record| {
                    record.class == INTERNET
                        && record.kind == Type::DNAME.0
                        && record.name != name
                        && suffix(name, &record.name)
                })
                .max_by_key(|record| record.name.len())
            {
                if reply.code != 0 {
                    return Err(Fault::Authentication.into());
                }
                let group = find(groups, &dname.name, Type::DNAME.0).ok_or(Fault::Malformed)?;
                let ttl = validation.positive_ttl(group)?;
                let destination = dname.target.as_ref().ok_or(Fault::Malformed)?;
                if reply
                    .answers
                    .iter()
                    .filter(|record| {
                        record.class == INTERNET
                            && record.kind == Type::DNAME.0
                            && record.name == dname.name
                    })
                    .any(|record| record.target.as_ref() != Some(destination))
                {
                    return Err(Fault::Malformed.into());
                }
                let split = name
                    .len()
                    .checked_sub(dname.name.len())
                    .ok_or(Fault::Malformed)?;
                let mut target = copy_slice(&name[..split])?;
                target
                    .try_reserve_exact(destination.len())
                    .map_err(Error::allocation)?;
                target.extend_from_slice(destination);
                let target = canonical(&target)?;
                if reply
                    .answers
                    .iter()
                    .filter(|record| {
                        record.class == INTERNET
                            && record.kind == Type::CNAME.0
                            && record.name == name
                    })
                    .any(|record| record.target.as_ref() != Some(&target))
                {
                    return Err(Fault::Authentication.into());
                }
                let expires = expires(now, ttl).min(dname.expiration);
                if matches!(wanted, Type::CNAME | Type::ALL) {
                    return Ok(Resolution::Answer(VerifiedAnswer::Synthesized(Answer {
                        kind: Type::CNAME.0,
                        expiration: expires,
                        data: target,
                    })));
                }
                return Ok(Resolution::Alias { target, expires });
            }
            let wanted_type = |kind| {
                kind == wanted || (wanted == Type::ALL && !matches!(kind, Type::OPT | Type::RRSIG))
            };
            let answers = || {
                reply.answers.iter().enumerate().filter(|(_, record)| {
                    record.class == INTERNET
                        && record.name == name
                        && wanted_type(Type(record.kind))
                })
            };
            let selected = answers().count();
            if selected != 0 {
                if reply.code != 0 {
                    return Err(Fault::Authentication.into());
                }
                let mut indices = Vec::new();
                indices
                    .try_reserve_exact(selected)
                    .map_err(Error::allocation)?;
                let mut cap = u64::MAX;
                for group in groups
                    .iter()
                    .filter(|group| group.owner == name && wanted_type(Type(group.kind)))
                {
                    let mut members = answers()
                        .filter_map(|(index, record)| (record.kind == group.kind).then_some(index));
                    if let Some(first) = members.next() {
                        let ttl = validation.positive_ttl(group)?;
                        cap = cap.min(expires(now, ttl));
                        indices.push(first);
                        indices.extend(members);
                    }
                }
                return Ok(Resolution::Answer(VerifiedAnswer::Records {
                    indices,
                    expires: cap,
                }));
            }
            let alias = reply.answers.iter().find(|record| {
                record.class == INTERNET && record.name == name && record.kind == Type::CNAME.0
            });
            if let Some(alias) = alias {
                if reply.code != 0 {
                    return Err(Fault::Authentication.into());
                }
                let group = find(groups, &alias.name, alias.kind).ok_or(Fault::Malformed)?;
                let ttl = validation.positive_ttl(group)?;
                let target = alias.target.as_ref().ok_or(Fault::Malformed)?;
                if reply
                    .answers
                    .iter()
                    .filter(|record| {
                        record.class == INTERNET
                            && record.name == alias.name
                            && record.kind == alias.kind
                    })
                    .any(|record| record.target.as_ref() != Some(target))
                {
                    return Err(Fault::Malformed.into());
                }
                return Ok(Resolution::Alias {
                    target: copy_slice(target)?,
                    expires: expires(now, ttl).min(alias.expiration),
                });
            }
            // A final negative needs both a genuine parent-trusted SOA and
            // the complete denial proof. Neither an empty packet nor AD is
            // a security receipt. Negative results have no cache entry here.
            let soa = find(groups, &keys.zone, Type::SOA.0).ok_or(Fault::Authentication)?;
            let checked_soa = validation.verify(soa)?;
            if checked_soa.wildcard() {
                return Err(Fault::Authentication.into());
            }
            let proof = validation.prove_negative(name, wanted.0, reply.code == 3)?;
            if proof.security() != denial::Security::Secure {
                // The chain walk, not a bare flag on an unrelated negative,
                // decides whether a real unsigned child may be queried.
                return Err(Fault::Authentication.into());
            }
            Ok(Resolution::Negative)
        })
    }

    fn convert(
        &self,
        records: impl ExactSizeIterator<Item = Answer>,
        server: SocketAddr,
        cap: u64,
    ) -> Result<Vec<Record>, Error> {
        let now = self.run.now(self.run.bounds.until())?.as_micros();
        let mut out = Vec::new();
        out.try_reserve_exact(records.len())
            .map_err(Error::allocation)?;
        let mut bytes = 0usize;
        for record in records {
            self.run.native(self.run.bounds.hard())?;
            bytes = bytes
                .checked_add(record.data.len())
                .ok_or(Fault::Overflow)?;
            if out.len() == self.run.shared.limits.records || bytes > self.run.shared.limits.bytes {
                return Err(Fault::Capacity.into());
            }
            let end = record.expiration.min(cap);
            let result = Record {
                origin: Origin::Dns(server.ip()),
                expiration_time: if end <= now { 0 } else { end },
                record_type: RecordType::new(u32::from(record.kind)),
                flags: if end <= now {
                    RecordFlags::RELATIVE_EXPIRATION
                } else {
                    RecordFlags::NONE
                },
                data: record.data,
            };
            result.as_data().validate_fixed_size()?;
            out.push(result);
        }
        self.run.now(self.run.bounds.until())?;
        Ok(out)
    }
}
