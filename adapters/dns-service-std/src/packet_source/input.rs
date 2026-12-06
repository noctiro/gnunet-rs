//! Original DNS storage and private reply ownership, independent of IP framing.
#[cfg(any(dns_raw_sources, test))]
use super::raw;
use crate::core;
#[cfg(target_os = "linux")]
use gnunet_native::transparent_dns::exclusion::{AdmittedDatagram, IngressObservation};
#[cfg(any(dns_ip_sources, test))]
use gnunet_service_runtime::framing::OwnedFrame;
use gnunet_types::Error as Fault;
use std::fmt;
use tokio::time::Instant;

/// A compact, checked DNS datagram paired with its original return owner.
pub(crate) struct OriginalInput {
    query: core::OwnedQuery,
    reply: ReplyOwner,
    received_at: Instant,
}
#[derive(Debug)]
pub(super) enum ReplyOwner {
    #[cfg(any(dns_raw_sources, test))]
    Raw(raw::Reply),
    #[cfg(target_os = "linux")]
    Transparent(AdmittedDatagram),
    #[cfg(windows)]
    Wfp(super::wfp::Endpoint),
    #[cfg(apple_dns_proxy)]
    Flow(gnunet_apple_dns_proxy::ReplyEndpoint),
}
#[cfg(target_os = "linux")]
impl ReplyOwner {
    fn ingress(&self) -> Option<&IngressObservation> {
        match self {
            Self::Transparent(endpoint) => Some(endpoint.ingress()),
            #[cfg(any(dns_raw_sources, test))]
            Self::Raw(_) => None,
        }
    }
}
#[derive(Debug)]
pub(crate) struct InputRefusal {
    pub reason: Fault,
    pub non_dns_udp: bool,
}
impl From<Fault> for InputRefusal {
    fn from(reason: Fault) -> Self {
        Self {
            reason,
            non_dns_udp: false,
        }
    }
}
/// One original host pairing. Endpoint observations alone cannot construct it.
#[derive(Debug)]
pub(crate) struct ReplyPermit<'id> {
    source: core::Source<'id>,
    request: core::Request<'id>,
    pub(super) owner: ReplyOwner,
}
/// Original request/source identity while a native operation owns its endpoint.
#[cfg(any(windows, test, apple_dns_proxy))]
#[derive(Debug)]
pub(super) struct PermitIdentity<'id> {
    source: core::Source<'id>,
    request: core::Request<'id>,
}
#[cfg(any(windows, test, apple_dns_proxy))]
impl<'id> PermitIdentity<'id> {
    pub(super) fn with_owner(self, owner: ReplyOwner) -> ReplyPermit<'id> {
        ReplyPermit {
            source: self.source,
            request: self.request,
            owner,
        }
    }
}
impl<'id> ReplyPermit<'id> {
    pub(crate) const fn request(&self) -> core::Request<'id> {
        self.request
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn ingress(&self) -> Option<&IngressObservation> {
        self.owner.ingress()
    }
    #[cfg(any(windows, test, apple_dns_proxy))]
    pub(super) fn into_parts(self) -> (PermitIdentity<'id>, ReplyOwner) {
        (
            PermitIdentity {
                source: self.source,
                request: self.request,
            },
            self.owner,
        )
    }
    pub(super) fn check(&self, effect: core::Effect<'id>) -> Result<(), Fault> {
        if effect.request() != self.request
            || effect.destination() != core::Destination::Source(self.source)
        {
            return Err(Fault::StaleGeneration);
        }
        Ok(())
    }
    /// The owning backend prepares its actual output before reserving an effect.
    /// This exclusive engine borrow permits no callback between the two steps.
    #[cfg(any(dns_ip_sources, test))]
    pub(super) fn prepare_with(
        &self,
        engine: &mut core::Engine<'id>,
        request: core::Request<'id>,
        encode: impl FnOnce(&[u8]) -> Result<OwnedFrame, Fault>,
    ) -> Result<(core::Effect<'id>, OwnedFrame), Fault> {
        if self.request != request {
            return Err(Fault::StaleGeneration);
        }
        let output = encode(engine.payload(request)?)?;
        let effect = engine.prepare_source(request)?.effect();
        if let Err(error) = self.check(effect) {
            engine.reject_prepared(effect)?;
            return Err(error);
        }
        Ok((effect, output))
    }
    #[cfg(apple_dns_proxy)]
    pub(crate) fn flow_id(&self) -> Option<gnunet_apple_dns_proxy::FlowId> {
        match &self.owner {
            #[cfg(any(dns_raw_sources, test))]
            ReplyOwner::Raw(_) => None,
            ReplyOwner::Flow(endpoint) => Some(endpoint.flow_id()),
        }
    }
}
impl OriginalInput {
    /// Only checked source adapters construct query/return-owner pairs.
    pub(super) fn checked(
        query: core::OwnedQuery,
        reply: ReplyOwner,
        received_at: Instant,
    ) -> Self {
        Self {
            query,
            reply,
            received_at,
        }
    }
    /// Original complete receive observation before admission or route qualification.
    pub(crate) const fn received_at(&self) -> Instant {
        self.received_at
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn ingress(&self) -> Option<&IngressObservation> {
        self.reply.ingress()
    }
    #[cfg(apple_dns_proxy)]
    pub(crate) fn flow_id(&self) -> Option<gnunet_apple_dns_proxy::FlowId> {
        match &self.reply {
            #[cfg(any(dns_raw_sources, test))]
            ReplyOwner::Raw(_) => None,
            ReplyOwner::Flow(endpoint) => Some(endpoint.flow_id()),
        }
    }
    /// Consume exact DNS bytes together with their original private return path.
    pub(crate) fn admit<'id>(
        self,
        engine: &mut core::Engine<'id>,
        source: core::Source<'id>,
        now: u64,
        until: u64,
        reserve: impl FnOnce(usize) -> Result<(), Fault>,
    ) -> Result<ReplyPermit<'id>, Fault> {
        let request = engine.intercept_owned_with(source, self.query, now, until, reserve)?;
        Ok(ReplyPermit {
            source,
            request,
            owner: self.reply,
        })
    }
    #[cfg(apple_dns_proxy)]
    pub(super) fn flow(datagram: gnunet_apple_dns_proxy::Datagram) -> Result<Self, InputRefusal> {
        let received_at = Instant::from_std(datagram.received_at());
        let (bytes, endpoint) = datagram.into_parts();
        Ok(Self::checked(
            core::OwnedQuery::new(bytes)?,
            ReplyOwner::Flow(endpoint),
            received_at,
        ))
    }
}
impl fmt::Debug for OriginalInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsOriginalInput")
            .field("bytes", &self.query.bytes().len())
            .field("reply", &self.reply)
            .finish()
    }
}

#[cfg(test)]
mod tests;
