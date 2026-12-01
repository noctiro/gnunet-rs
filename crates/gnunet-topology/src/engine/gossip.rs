//! HELLO selection and ownership of admitted sends.

use super::{Engine, Node, Row, plus, suppression::Sources};
use core::num::NonZeroU64;
use gnunet_resources::PackedSlot;
use gnunet_types::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Stamp {
    revision: u64,
    connection: u64,
    serial: NonZeroU64,
}

// The target owns this entry; the reference count pins the original source slot.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct InFlight {
    stamp: Stamp,
    source: PackedSlot,
}

/// Original immutable full HELLO advertisement intent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gossip {
    target: Node,
    source: Node,
    stamp: Stamp,
}

impl Gossip {
    /// Original recipient allocation.
    pub const fn target(&self) -> &Node {
        &self.target
    }

    /// Original advertised peer allocation.
    pub const fn source(&self) -> &Node {
        &self.source
    }

    /// Original HELLO revision.
    pub const fn revision(&self) -> u64 {
        self.stamp.revision
    }

    const fn in_flight(&self) -> InFlight {
        InFlight {
            stamp: self.stamp,
            source: self.source.slot,
        }
    }
}

/// Prepared borrowed bytes; failure to copy/admit does not consume the intent.
pub struct Advertisement<'a> {
    /// Original immutable intent.
    pub job: Gossip,
    /// Exact full official HELLO message.
    pub bytes: &'a [u8],
}

impl Engine {
    fn ready_sources(&mut self, now: u64) -> Result<Sources, Error> {
        let mut sources = Sources::new();
        let mut renewed = Sources::new();
        let until = plus(now, self.limits.repeat_interval);
        for (slot, row) in self.peers.iter_mut() {
            if let Some(hello) = row.hello.as_mut()
                && hello.expiration > now
            {
                sources.insert(slot);
                if hello.suppression_until <= now {
                    hello.suppression_until = until?;
                    renewed.insert(slot);
                }
            }
        }
        if !renewed.is_empty() {
            for row in self.peers.values_mut() {
                row.sent.clear_sources(&renewed);
            }
        }
        Ok(sources)
    }

    /// Fair immutable candidate. Renew elapsed windows, but do not consume a send.
    pub fn advertisement(&mut self, now: u64) -> Result<Option<Advertisement<'_>>, Error> {
        let sources = self.ready_sources(now)?;
        let Some(local) = self.local.filter(|_| !sources.is_empty()) else {
            return Ok(None);
        };
        let candidate = self.peers.round(self.cursor).find_map(|(slot, target)| {
            if !target.connected
                || target.peer == local
                || target.gossip.is_some()
                || now < target.next
            {
                return None;
            }
            let source = target.sent.next_source(slot, target.cursor, &sources)?;
            Some((slot, source))
        });
        let Some((target, source)) = candidate else {
            return Ok(None);
        };
        let serial = self.next_serial()?;
        self.peers
            .get_mut(target)
            .ok_or(Error::Stale)?
            .sent
            .prepare(source, self.limits.peers)?;
        let recipient = self.peers.get(target).ok_or(Error::Stale)?;
        let advertised = self.peers.get(source).ok_or(Error::Stale)?;
        let hello = advertised.hello.as_ref().ok_or(Error::Stale)?;
        Ok(Some(Advertisement {
            job: Gossip {
                target: self.peers.node(target, recipient),
                source: self.peers.node(source, advertised),
                stamp: Stamp {
                    revision: advertised.hello_revision,
                    connection: recipient.connection,
                    serial,
                },
            },
            bytes: &hello.bytes,
        }))
    }

    fn gossip_rows(&mut self, job: &Gossip) -> Result<(&mut Row, &mut Row), Error> {
        self.peers.original_pair_mut(&job.target, &job.source)
    }

    /// Actual immutable native send admission, after fallible copying succeeded.
    pub fn gossip_queued(&mut self, job: &Gossip) -> Result<(), Error> {
        let next = self.next_serial();
        let (target, source) = self.gossip_rows(job)?;
        if source.hello.is_none()
            || job.stamp.serial != next?
            || target.gossip.is_some()
            || !target.connected
            || target.connection != job.stamp.connection
            || source.hello_revision != job.stamp.revision
        {
            return Err(Error::Stale);
        }
        // Every reference owns a different recipient slot within MAX_PEERS.
        source.gossip_references += 1;
        target.gossip = Some(job.in_flight());
        self.next = job.stamp.serial.get();
        self.cursor = job.target.slot.after();
        Ok(())
    }

    fn owned_gossip(&mut self, job: &Gossip) -> Result<(&mut Row, &mut Row), Error> {
        let (target, source) = self.gossip_rows(job)?;
        if target.gossip != Some(job.in_flight()) {
            return Err(Error::Stale);
        }
        Ok((target, source))
    }

    /// Original send terminal observation. `whole` must come from actual complete
    /// CORE payload bytes; it proves no remote delivery or address authentication.
    pub fn gossip_finished(&mut self, job: &Gossip, whole: bool, now: u64) -> Result<(), Error> {
        let interval = if whole {
            self.limits.advertisement_interval
        } else {
            self.limits.retry_interval
        };
        let (target, source) = self.owned_gossip(job)?;
        target.next = plus(now, interval)?;
        target.cursor = job.source.slot.after();
        target.gossip = None;
        source.gossip_references -= 1;
        if whole && source.hello.is_some() && source.hello_revision == job.stamp.revision {
            target.sent.mark(job.source.slot);
        }
        Ok(())
    }

    /// Actual original native cancellation/retirement, without sampling a clock.
    pub fn gossip_retired(&mut self, job: &Gossip) -> Result<(), Error> {
        let (target, source) = self.owned_gossip(job)?;
        target.next = 0;
        target.gossip = None;
        source.gossip_references -= 1;
        Ok(())
    }
}
