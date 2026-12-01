//! Bounded actual forwarding owner. All IO/clock/entropy is an explicit port.
use crate::{
    AfProfile, Family, PeerProfiles,
    nat::{Entropy, Pool},
    packet::{Forward, Returned},
    policy::{Endpoint, Policy, Protocol, Tuple},
};
use alloc::{collections::VecDeque, rc::Rc};
use core::num::{NonZeroU64, NonZeroUsize};
use gnunet_resources::PackedSlot;
use gnunet_types::{Error, MonoInstant};
use gnunet_wire::official::vpn::PeerMessage;
mod types;
use types::Stamp;
pub use types::{
    Closed, Config, Dns, Effect, Flow, Info, Input, InputBatch, Limits, Output, Service, Source,
    Target, TcpState, Tun, Write,
};
mod dns;
mod flows;
mod forward;
mod outputs;
mod processing;
mod retirement;
mod returned;
mod services;
struct Receipt {
    serial: NonZeroU64,
    expires: u64,
    state: ReceiptState,
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum ReceiptState {
    Pending,
    Ready,
    Issued,
}
impl Receipt {
    fn pending(serial: NonZeroU64, expires: u64) -> Self {
        Self {
            serial,
            expires,
            state: ReceiptState::Pending,
        }
    }

    fn written(&mut self) {
        if self.state == ReceiptState::Pending {
            self.state = ReceiptState::Ready;
        }
    }

    fn issued(&self) -> bool {
        self.state == ReceiptState::Issued
    }
}
struct TunAttachment {
    token: Tun,
    headroom: usize,
}
#[derive(Clone, Copy)]
struct ChannelAf {
    fallback: AfProfile,
    assigned: Option<AfProfile>,
    observed: Option<AfProfile>,
}

impl ChannelAf {
    fn receive(&mut self, bytes: &[u8]) -> Result<AfProfile, Error> {
        if let Some(observed) = self.observed {
            return Ok(observed);
        }
        let fallback = self.fallback;
        self.observed = PeerMessage::exit_request_af(bytes)?.and_then(|af| {
            if af == fallback.ipv4 {
                None
            } else if af == fallback.ipv6 {
                Some(fallback)
            } else {
                AfProfile::from_official_ipv6(af)
            }
        });
        Ok(self.observed.unwrap_or(fallback))
    }

    fn reply(self) -> AfProfile {
        self.assigned.or(self.observed).unwrap_or(self.fallback)
    }
}

use flows::{Flows, Record};
use outputs::{Pending, Side};
use services::{Route, ServicePorts};
/// One explicit no_std/alloc EXIT forwarding engine. Actual native adapters own
/// all CADET/TUN/DNS sockets and report their original physical completions.
pub struct Engine<'a> {
    config: Config<'a>,
    services: ServicePorts<'a>,
    limits: Limits,
    stamp: Rc<Stamp>,
    next: u64,
    source: Option<Source>,
    tun: Option<TunAttachment>,
    flows: Flows,
    processing_reserved: usize,
    tun_queue: VecDeque<Pending>,
    peer_queue: VecDeque<Pending>,
    queued_bytes: usize,
    stopping: bool,
    source_close_issued: bool,
    tun_close_issued: bool,
}
impl<'a> Engine<'a> {
    /// Validate explicit configured sources and reserve bounded metadata only.
    pub fn new(config: Config<'a>, limits: Limits) -> Result<Self, Error> {
        limits.validate()?;
        config.policy.validate()?;
        if let Some(p) = config.ipv4 {
            p.validate()?;
            if p.family() != Family::V4 {
                return Err(Error::InvalidInput);
            }
        }
        if let Some(p) = config.ipv6 {
            p.validate()?;
            if p.family() != Family::V6 {
                return Err(Error::InvalidInput);
            }
        }
        Ok(Self {
            config,
            services: ServicePorts::new(config.services)?,
            limits,
            stamp: Rc::new(Stamp { _marker: 0 }),
            next: 0,
            source: None,
            tun: None,
            flows: Flows::new(limits.flows)?,
            processing_reserved: 0,
            tun_queue: VecDeque::new(),
            peer_queue: VecDeque::new(),
            queued_bytes: 0,
            stopping: false,
            source_close_issued: false,
            tun_close_issued: false,
        })
    }
    fn serial(&mut self) -> Result<NonZeroU64, Error> {
        let n = self
            .next
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Overflow)?;
        self.next = n.get();
        Ok(n)
    }
    fn time(&mut self, now: MonoInstant) -> Result<u64, Error> {
        self.flows.observe(now)
    }
    fn flow_slot(&self, flow: &Flow) -> Result<PackedSlot, Error> {
        if !Rc::ptr_eq(&self.stamp, &flow.owner) {
            return Err(Error::Stale);
        }
        self.flows
            .get(flow.slot)
            .filter(|r| r.serial == flow.serial)
            .map(|_| flow.slot)
            .ok_or(Error::Stale)
    }
    fn record(&self, slot: PackedSlot) -> Result<&Record, Error> {
        self.flows.get(slot).ok_or(Error::Stale)
    }
    fn edit_record<R>(
        &mut self,
        slot: PackedSlot,
        edit: impl FnOnce(&mut Record) -> R,
    ) -> Result<R, Error> {
        self.flows.edit(slot, edit).ok_or(Error::Stale)
    }
    fn valid_source(&self, source: &Source) -> Result<(), Error> {
        if self.source.as_ref() == Some(source) {
            Ok(())
        } else {
            Err(Error::Stale)
        }
    }
    fn valid_tun(&self, tun: &Tun) -> Result<(), Error> {
        if self.tun.as_ref().is_some_and(|port| port.token == *tun) {
            Ok(())
        } else {
            Err(Error::Stale)
        }
    }
    fn check_flow_source(&self, record: &Record) -> Result<(), Error> {
        if self
            .source
            .as_ref()
            .is_some_and(|s| s.serial == record.source)
        {
            Ok(())
        } else {
            Err(Error::Stale)
        }
    }
    /// Register one actual CADET attachment after native success. No IO is done.
    pub fn attached(&mut self) -> Result<Source, Error> {
        if self.stopping {
            return Err(Error::Closed);
        }
        self.source_close_issued = false;
        if self.source.is_some() {
            return Err(Error::Conflict);
        }
        let source = Source {
            owner: self.stamp.clone(),
            serial: self.serial()?,
        };
        self.source = Some(source.clone());
        Ok(source)
    }
    /// Register a verified packet source with its required output prefix space.
    /// Use zero headroom for a port that writes bare IP packets.
    pub fn tun_attached(&mut self, headroom: usize) -> Result<Tun, Error> {
        if self.stopping {
            return Err(Error::Closed);
        }
        if self.tun.is_some() {
            return Err(Error::Conflict);
        }
        let tun = Tun {
            owner: self.stamp.clone(),
            serial: self.serial()?,
        };
        self.tun_close_issued = false;
        self.tun = Some(TunAttachment {
            token: tun.clone(),
            headroom,
        });
        Ok(tun)
    }
    /// Bind the authenticated peer and target from one accepted CADET channel.
    /// A full table requests oldest live closure and returns WouldBlock; no slot
    /// is reused until its IO debts and configured NAT quarantine are finished.
    pub fn accept(
        &mut self,
        source: &Source,
        peer: [u8; 32],
        target: Target,
        now: MonoInstant,
    ) -> Result<Flow, Error> {
        self.valid_source(source)?;
        let now = self.time(now)?;
        let route = match target {
            Target::Internet(Family::V4) if !self.config.policy.ipv4 => {
                return Err(Error::Unavailable);
            }
            Target::Internet(Family::V6) if !self.config.policy.ipv6 => {
                return Err(Error::Unavailable);
            }
            Target::Internet(family) => Route::Internet(family),
            Target::Service(port) => Route::Service(self.services.bind(&port)?),
            Target::Dns if !self.config.dns => return Err(Error::Unavailable),
            Target::Dns => Route::Dns,
        };
        if self.flows.is_full() {
            if let Some(i) = self
                .flows
                .ordered()
                .filter(|(_, r)| !r.closing)
                .min_by_key(|(_, r)| r.last)
                .map(|(i, _)| i)
            {
                self.close_slot(i, Some(Error::Capacity));
            }
            return Err(Error::WouldBlock);
        }
        let idle = now.checked_add(self.limits.idle).ok_or(Error::Overflow)?;
        let serial = self.serial()?;
        let slot = self.flows.insert(Record::new(
            serial,
            source.serial,
            peer,
            route,
            ChannelAf {
                fallback: self.config.peer_profiles.fallback(),
                assigned: self.config.peer_profiles.assigned(&peer),
                observed: None,
            },
            now,
            idle,
        ))?;
        Ok(Flow {
            owner: self.stamp.clone(),
            serial,
            slot,
        })
    }
    /// Exact original observed flow metadata; no native authority is minted.
    pub fn info(&self, flow: &Flow) -> Result<Info, Error> {
        let r = self.record(self.flow_slot(flow)?)?;
        Ok(Info {
            source: Source {
                owner: self.stamp.clone(),
                serial: r.source,
            },
            peer: r.peer,
            target: r.route.original(&self.services),
            tuple: r.tuple(),
            closing: r.closing,
            peer_closed: r.peer_closed,
            tcp: r.tcp,
        })
    }
    /// Whether this untouched owner may bind to a new native scheduling epoch.
    /// Quiescence alone is insufficient: retired sources, sampled time and even
    /// fully expired flow history must never acquire a replacement time origin.
    #[must_use]
    pub fn is_pristine(&self) -> bool {
        self.next == 0
            && self.flows.last_sample().is_none()
            && self.source.is_none()
            && self.tun.is_none()
            && self.flows.is_empty()
            && self.processing_reserved == 0
            && self.tun_queue.is_empty()
            && self.peer_queue.is_empty()
            && self.queued_bytes == 0
            && !self.stopping
            && !self.source_close_issued
            && !self.tun_close_issued
    }
    /// Actual IO quiescence, separate from retained memory-only NAT quarantine.
    #[must_use]
    pub fn is_quiescent(&self) -> bool {
        self.processing_reserved == 0
            && self.source.is_none()
            && self.tun.is_none()
            && self.tun_queue.is_empty()
            && self.peer_queue.is_empty()
            && self.flows.values().all(|r| r.peer_closed && !r.has_dns())
    }
}
