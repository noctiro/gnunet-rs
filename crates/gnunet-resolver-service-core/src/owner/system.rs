//! Typed native system lookup and result admission.
use super::{
    ClientId, DNS_TIMEOUT, LookupId, LookupSource, PairId, Resolver, Scratch, State, StoredEffect,
    StoredPayload, StoredSystemQuestion, SystemPhase,
};
use crate::{
    pool::{Append, ReservedBlob},
    storage::Limits,
};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use gnunet_client::resolver::{Family, Query as ResolverQuery, Request};
use gnunet_types::{Error, MonoInstant};
use gnunet_wire::official::{MessageHeader, message_type};

/// Original native query and its requested address family.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SystemQuestion<'a> {
    /// Resolve the original hostname under the system's name service policy.
    Forward {
        /// Caller-requested address family, including any native family.
        family: Family,
        /// Original UTF-8 hostname, without the IPC terminator.
        hostname: &'a str,
    },
    /// Resolve a name for the original IP address.
    Reverse(IpAddr),
}
/// Native system resolution work scoped to this lookup and its deadline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SystemQuery<'a> {
    /// Original lookup generation, also the native association identity.
    pub lookup: LookupId,
    /// Original monotonic timeout, shared with the service owner.
    pub deadline: MonoInstant,
    /// Query to submit without DNSSTUB suffix or cache processing.
    pub question: SystemQuestion<'a>,
}
/// A native result to project into the existing RESOLVER wire response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SystemAnswer<'a> {
    /// IPv4 address.
    V4(Ipv4Addr),
    /// IPv6 address without an interface scope.
    V6(Ipv6Addr),
    /// Reverse name without a NUL terminator.
    Name(&'a [u8]),
}

enum ReservedQuestion<'a> {
    Forward {
        family: Family,
        hostname: ReservedBlob<'a>,
    },
    Reverse(IpAddr),
}

impl ReservedQuestion<'_> {
    fn publish(self) -> StoredSystemQuestion {
        match self {
            Self::Forward { family, hostname } => StoredSystemQuestion::Forward {
                family,
                hostname: hostname.publish(),
            },
            Self::Reverse(address) => StoredSystemQuestion::Reverse(address),
        }
    }
}

enum Completion {
    Delivered,
    Unavailable,
}

fn payload(
    question: StoredSystemQuestion,
    answer: SystemAnswer<'_>,
    limits: Limits,
    names: &mut Append<'_, '_>,
) -> Result<StoredPayload, Error> {
    let (payload, len) = match (question, answer) {
        (
            StoredSystemQuestion::Forward {
                family: Family::Any | Family::V4,
                ..
            },
            SystemAnswer::V4(address),
        ) => {
            let bytes = address.octets();
            (StoredPayload::Ipv4(bytes), bytes.len())
        }
        (
            StoredSystemQuestion::Forward {
                family: Family::Any | Family::V6,
                ..
            },
            SystemAnswer::V6(address),
        ) => {
            let bytes = address.octets();
            (StoredPayload::Ipv6(bytes), bytes.len())
        }
        (StoredSystemQuestion::Reverse(_), SystemAnswer::Name(name))
            if !name.is_empty() && !name.contains(&0) =>
        {
            let size = name.len().checked_add(9).ok_or(Error::Overflow)?;
            MessageHeader::from_total_size(message_type::RESOLVER_RESPONSE, size)?;
            if name.len() > limits.max_name_bytes {
                return Err(Error::Capacity);
            }
            let key = names.copy(name)?;
            return Ok(StoredPayload::Hostname(names.view().scope().bind(key)));
        }
        _ => return Err(Error::InvalidInput),
    };
    if len > limits.max_record_bytes {
        return Err(Error::Capacity);
    }
    Ok(payload)
}

impl State<'_> {
    fn finish_system<'b>(
        &mut self,
        scope: PairId,
        id: LookupId,
        completion: Completion,
        answers: impl IntoIterator<Item = SystemAnswer<'b>>,
        limits: Limits,
    ) -> Result<(), Error> {
        let (expected, wrong_phase) = match completion {
            Completion::Delivered => (SystemPhase::Active, Error::StaleGeneration),
            Completion::Unavailable => (SystemPhase::AwaitAdmission, Error::InvalidInput),
        };
        let active = self.active(scope, id)?;
        let LookupSource::System { question, phase } = active.source else {
            return Err(wrong_phase);
        };
        if phase != expected {
            return Err(wrong_phase);
        }
        self.client(scope, active.client)?;

        let retirement = self.lookups.reserve_retirement(id.id)?;
        let mut names = self.cache.pool.append();
        let mut replies = self.effects.batch();
        let effect = |payload| StoredEffect::Output {
            client: active.client,
            wire: active.wire,
            payload,
        };
        for answer in answers {
            replies.push(effect(payload(question, answer, limits, &mut names)?))?;
        }
        replies.push(effect(StoredPayload::End))?;

        let original_name = match question {
            StoredSystemQuestion::Forward { hostname, .. } => Some(hostname),
            StoredSystemQuestion::Reverse(_) => None,
        };
        names.publish(original_name)?;
        // Admission already removed the start from the queue; only its lease
        // may still be present. Other effects never belong to this lookup.
        retirement.publish();
        if self.current.is_some_and(|current| matches!(current.effect, StoredEffect::SystemQuery(original) if original == id)) {
            self.current = None;
        }
        replies.publish();
        Ok(())
    }
}

impl<'a> Resolver<'a> {
    /// Admit a request for the system's resolver, which owns search, hosts and
    /// caches. Uses the original C-string prefix without expanding the name.
    ///
    /// # Errors
    /// Invalid scratch, stale clients, deadline overflow or insufficient
    /// storage leave the lookup and effect queues unchanged.
    pub fn request_system(
        &mut self,
        s: &mut Scratch<'a>,
        client: ClientId,
        request: Request<'_>,
        now: MonoInstant,
    ) -> Result<Option<LookupId>, Error> {
        self.check_scratch(s)?;
        self.state.client(self.scope, client)?;
        let wire = request.id();
        let question = match request.query() {
            ResolverQuery::Forward { family, hostname } => {
                let end = hostname
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(hostname.len());
                let hostname = &hostname[..end];
                if hostname.len() >= 255 {
                    self.state
                        .disconnect(self.scope, client, Some(Error::TooLarge))?;
                    return Ok(None);
                }
                if hostname.is_empty() || core::str::from_utf8(hostname).is_err() {
                    self.state.output(client, wire, StoredPayload::End)?;
                    return Ok(None);
                }
                ReservedQuestion::Forward {
                    family,
                    hostname: self.state.cache.reserve_text(hostname)?,
                }
            }
            ResolverQuery::Reverse(address) => ReservedQuestion::Reverse(address),
        };
        let deadline = MonoInstant(now.0.checked_add(DNS_TIMEOUT).ok_or(Error::Overflow)?);
        let lookup = self.state.lookups.reserve(deadline)?;
        let effect = self.state.effects.reserve()?;
        let source = LookupSource::System {
            question: question.publish(),
            phase: SystemPhase::Queued,
        };
        let lookup = lookup.publish(client, wire, source);
        effect.publish(StoredEffect::SystemQuery(lookup));
        Ok(Some(lookup))
    }
    /// Confirm real admission of the leased system query. The host must still
    /// release its start ticket after adopting the operation.
    ///
    /// # Errors
    /// Returns `StaleGeneration` for a stale lookup and `InvalidInput` if it
    /// is not a system lookup awaiting admission.
    pub fn system_admitted(&mut self, id: LookupId) -> Result<(), Error> {
        match self.state.source_mut(self.scope, id)? {
            LookupSource::System { phase, .. } if *phase == SystemPhase::AwaitAdmission => {
                *phase = SystemPhase::Active;
                Ok(())
            }
            _ => Err(Error::InvalidInput),
        }
    }
    /// Retire a system start that could not be submitted and emit one END.
    /// The start lease is consumed only when END has space in the queue.
    pub fn system_unavailable(&mut self, s: &mut Scratch<'a>, id: LookupId) -> Result<(), Error> {
        self.check_scratch(s)?;
        self.state.finish_system(
            self.scope,
            id,
            Completion::Unavailable,
            core::iter::empty(),
            self.limits,
        )
    }
    /// Deliver a completed native operation. The host runs due timeouts before
    /// delivery and retains the response if capacity prevents atomic admission.
    /// Rows and END use normal IPC output ownership and do not populate cache.
    ///
    /// # Errors
    /// An invalid answer, stale lookup, foreign scratch or storage refusal
    /// publishes no rows and leaves any original lookup and start lease intact.
    pub fn system_result<'b>(
        &mut self,
        s: &mut Scratch<'a>,
        id: LookupId,
        answers: impl IntoIterator<Item = SystemAnswer<'b>>,
    ) -> Result<(), Error> {
        self.check_scratch(s)?;
        self.state
            .finish_system(self.scope, id, Completion::Delivered, answers, self.limits)
    }
}
