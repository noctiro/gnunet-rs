//! Serve the exact current PILS or locally signed direct-IP HELLO.
use super::*;
use crate::own_hello::{Announcement, OwnHello};
use gnunet_hello::{DhtPrefix, Hello, Limits as HelloLimits};
use gnunet_pils::client::{Announcement as PilsAnnouncement, Epoch, Identity};
use gnunet_wire::official::MessageHeader;
use std::borrow::Cow;

pub(super) struct PilsHello<'id> {
    epoch: Epoch<'id>,
    revision: u64,
    prefix: DhtPrefix,
    normalized: Option<Vec<u8>>,
}

impl<'id> PilsHello<'id> {
    pub(super) fn prepare(
        observation: PilsAnnouncement<'_, 'id>,
        limits: HelloLimits,
    ) -> Result<Self, Fault> {
        let (prefix, bytes) = DhtPrefix::from_block(observation.block(), limits)?;
        let identity = observation.identity();
        Ok(Self {
            epoch: identity.epoch(),
            revision: identity.revision(),
            prefix,
            normalized: match bytes {
                Cow::Borrowed(_) => None,
                Cow::Owned(bytes) => Some(bytes),
            },
        })
    }

    fn current<'source>(
        &'source self,
        signer: &'source Signer<'id>,
    ) -> Option<Announcement<'source>> {
        let observation = signer.announcement()?;
        let identity = observation.identity();
        if self.epoch != identity.epoch() || self.revision != identity.revision() {
            return None;
        }
        Some(Announcement {
            peer: identity.peer(),
            expiration: identity.expiration(),
            block: self
                .normalized
                .as_deref()
                .unwrap_or_else(|| observation.block()),
            prefix: &self.prefix,
        })
    }
}

fn serving<'hello, 'id>(
    ip: Option<&crate::ip::Client<'id>>,
    own: &'hello OwnHello<'id>,
    pils: Option<&'hello PilsHello<'id>>,
    signer: &'hello Signer<'id>,
) -> Option<Announcement<'hello>> {
    match ip {
        Some(ip) if ip.addresses_current() => own.announcement(),
        Some(_) => None,
        None => pils?.current(signer),
    }
}

pub(super) fn encode_url(hello: Option<Hello<'_>>) -> Result<Vec<u8>, Error> {
    let Some(hello) = hello else {
        let mut frame = discovery::buffer(HEADER_LEN)?;
        ipc::encode_hello(None, false, &mut frame)?;
        return Ok(frame);
    };
    let url_len = hello.url_len()?;
    let payload_len = url_len.checked_add(1).ok_or(Fault::TooLarge)?;
    let header = MessageHeader::new(mt::DHT_CLIENT_HELLO_URL, payload_len)?;
    let mut frame = discovery::buffer(header.size())?;
    hello.write_url(&mut frame[HEADER_LEN..])?;
    ipc::encode_hello_url_in_place(&mut frame, url_len)?;
    Ok(frame)
}

fn check_peer(hello: &Announcement<'_>, routing_identity: Option<[u8; 32]>) -> Result<(), Error> {
    if Some(*hello.peer.as_bytes()) != routing_identity {
        return Err(Error(Arc::new(Cause::Identity)));
    }
    Ok(())
}

impl<'id> Server<'id> {
    pub(super) fn pils_identity(
        &mut self,
        identity: Identity<'id>,
        anchor: Anchor,
    ) -> Result<Event, Error> {
        self.observe_identity(*identity.peer().as_bytes(), anchor)?;
        if let Some(announcement) = self.signer.announcement() {
            if self.ip.is_none() {
                // Drop any previous normalization before preparing this observation.
                self.pils_hello = None;
                self.pils_hello = Some(PilsHello::prepare(announcement, self.limits.hello)?);
            }
            self.hello_refresh = self.ip.is_some();
            self.prepare_ip_addresses(anchor.now)?;
            for peer in &mut self.peers {
                peer.hello_pending = true;
            }
            self.own_hello_pending = true;
            self.report.hello_observations = self.report.hello_observations.saturating_add(1);
        }
        Ok(self.ready()?.unwrap_or(Event::Activity(Provider::Pils)))
    }

    pub(super) fn local_hello_reply(&mut self, now: u64) -> Result<Vec<u8>, Error> {
        let Some(announcement) = serving(
            self.ip.as_ref(),
            &self.own_hello,
            self.pils_hello.as_ref(),
            &self.signer,
        ) else {
            return encode_url(None);
        };
        check_peer(&announcement, self.routing_identity)?;
        if announcement.expiration < AbsoluteTime::from_micros(now) {
            return encode_url(None);
        }
        let hello = self
            .block_work
            .hello
            .parse_block(announcement.block, self.limits.hello)?;
        encode_url(Some(hello))
    }

    pub(super) fn local_hello_work(&mut self, anchor: Anchor) -> Result<bool, Error> {
        if !self.own_hello_pending {
            return Ok(false);
        }
        if let Some(ip) = self.ip.as_ref() {
            if !ip.addresses_current() {
                return Ok(false);
            }
            if self.signer.idle()
                && let Some(request) = self
                    .own_hello
                    .request(AbsoluteTime::from_micros(anchor.now))?
            {
                // The Signer already owns the operation's native alarm.
                let targets = Targets::after(self.clock.as_ref(), self.limits.output_lifetime)?;
                targets.check(self.clock.as_ref())?;
                let revision = request.revision;
                self.signer.start_hello(request, targets.hard)?;
                self.own_hello.started(revision)?;
                return Ok(true);
            }
        }
        let Some(announcement) = serving(
            self.ip.as_ref(),
            &self.own_hello,
            self.pils_hello.as_ref(),
            &self.signer,
        ) else {
            return Ok(false);
        };
        check_peer(&announcement, self.routing_identity)?;
        // Cache ingress validates at its own operation time before retention.
        let mut blocks = self.block_work.plugins(&self.blocks, self.limits.hello);
        match self
            .owner
            .as_mut()
            .ok_or(Fault::NotReady)?
            .observe_local_hello(announcement.block, anchor.now, &mut blocks)
        {
            Ok(()) | Err(Fault::Deadline) => self.own_hello_pending = false,
            Err(Fault::Capacity | Fault::WouldBlock) => return Ok(false),
            Err(e) => return Err(e.into()),
        }
        Ok(true)
    }

    pub(super) fn hello_work(&mut self, anchor: Anchor) -> Result<bool, Error> {
        // Cache complete verified remote HELLOs without a synthetic PUT client.
        if let Some(i) = self.discovery.records.iter().position(|r| r.cache_pending) {
            let r = &self.discovery.records[i];
            let mut blocks = self.block_work.plugins(&self.blocks, self.limits.hello);
            match self.owner.as_mut().ok_or(Fault::NotReady)?.observe_hello(
                r.block(),
                anchor.now,
                &mut blocks,
            ) {
                Ok(()) => self.discovery.records[i].cache_pending = false,
                Err(Fault::Capacity | Fault::WouldBlock) => return Ok(false),
                Err(e) => return Err(e.into()),
            }
            return Ok(true);
        }
        let Some(first) = self.peers.iter().position(|peer| peer.hello_pending) else {
            return Ok(false);
        };
        let Some(announcement) = serving(
            self.ip.as_ref(),
            &self.own_hello,
            self.pils_hello.as_ref(),
            &self.signer,
        ) else {
            return Ok(false);
        };
        check_peer(&announcement, self.routing_identity)?;
        if announcement.expiration < AbsoluteTime::from_micros(anchor.now) {
            return Ok(false);
        }
        let frame = announcement.frame()?;
        for index in first..self.peers.len() {
            let peer = &self.peers[index];
            // The DHT frame omits its public key, which the receiver gets from
            // the selected carrier when verifying purpose7.
            if !peer.hello_pending || !self.native_identity_matches(peer.native) {
                continue;
            }
            let native = peer.native;
            if !self.frame_fits(native, frame.encoded_len()) {
                self.peers[index].hello_pending = false;
                self.report.record(Cause::Protocol(Fault::TooLarge));
                return Ok(true);
            }
            let mut outgoing = outgoing::Outgoing::new(
                &mut self.core,
                &mut self.ip,
                &mut self.sends,
                self.clock.as_ref(),
                &mut self.report,
                self.limits.native_sends,
            );
            let admission = outgoing.send(
                native,
                outgoing::Request::Hello {
                    frame,
                    lifetime: self.limits.output_lifetime,
                },
            )?;
            if matches!(admission, outgoing::Admission::Accepted) {
                self.peers[index].hello_pending = false;
                return Ok(true);
            }
        }
        Ok(false)
    }
}
