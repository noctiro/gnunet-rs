//! A local DHT HELLO assembled from actual public sources and signed by PILS.
//! No address FEED/global PID derivation, private key or fabricated PILS update.
use gnunet_eddsa::{EddsaPublicKey, EddsaSignature};
use gnunet_hello::{
    BLOCK_HEADER_LEN, BlockHeader, DhtPrefix, HelloBuilder, Limits, SIGNATURE_PURPOSE,
    SIGNED_PAYLOAD_LEN, SignatureProfile,
};
use gnunet_pils::client::{Announcement as PilsAnnouncement, Identity};
use gnunet_types::{AbsoluteTime, Error};
use gnunet_wire::official::FrameParts;

struct Inflight<'id> {
    revision: u64,
    snapshot: Snapshot<'id>,
}
struct Snapshot<'id> {
    region: [u8; SIGNED_PAYLOAD_LEN],
    block: Block<'id>,
}
struct Block<'id> {
    identity: Identity<'id>,
    bytes: Vec<u8>,
    prefix: DhtPrefix,
}
enum Latest<'id> {
    Prepared(Snapshot<'id>),
    Published(Block<'id>),
}
impl<'id> Latest<'id> {
    fn block(&self) -> &Block<'id> {
        match self {
            Self::Prepared(snapshot) => &snapshot.block,
            Self::Published(block) => block,
        }
    }
}
/// Canonical addresses and verified metadata from one local HELLO observation.
pub(crate) struct Announcement<'block> {
    pub peer: EddsaPublicKey,
    pub expiration: AbsoluteTime,
    pub block: &'block [u8],
    pub prefix: &'block DhtPrefix,
}
impl<'block> Announcement<'block> {
    pub fn frame(&self) -> Result<FrameParts<'block>, Error> {
        self.prefix.frame(self.block)
    }
}
/// Exact purpose region of the original prepared address snapshot.
pub(crate) struct SignRequest<'snapshot, 'id> {
    pub revision: u64,
    pub identity: Identity<'id>,
    pub region: &'snapshot [u8; SIGNED_PAYLOAD_LEN],
}
pub(crate) struct OwnHello<'id> {
    limits: Limits,
    profile: SignatureProfile,
    maximum: usize,
    revision: u64,
    latest: Option<Latest<'id>>,
    inflight: Option<Inflight<'id>>,
}
impl<'id> OwnHello<'id> {
    pub fn new(limits: Limits, profile: SignatureProfile, maximum: usize) -> Result<Self, Error> {
        if limits.maximum_input_bytes < BLOCK_HEADER_LEN || maximum < core::mem::size_of::<Self>() {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            limits,
            profile,
            maximum,
            revision: 0,
            latest: None,
            inflight: None,
        })
    }
    fn retained(&self) -> Result<usize, Error> {
        let latest = self
            .latest
            .as_ref()
            .map_or(0, |state| state.block().bytes.capacity());
        let inflight = self
            .inflight
            .as_ref()
            .map_or(0, |attempt| attempt.snapshot.block.bytes.capacity());
        core::mem::size_of::<Self>()
            .checked_add(latest)
            .and_then(|n| n.checked_add(inflight))
            .ok_or(Error::Overflow)
    }
    fn buffer(&self, n: usize) -> Result<Vec<u8>, Error> {
        let remaining = self
            .maximum
            .checked_sub(self.retained()?)
            .ok_or(Error::Capacity)?;
        if n > remaining {
            return Err(Error::Capacity);
        }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(n).map_err(|_| Error::Capacity)?;
        if bytes.capacity() > remaining {
            return Err(Error::Capacity);
        }
        bytes.resize(n, 0);
        Ok(bytes)
    }
    fn same(&self, identity: Identity<'id>, addresses: &[u8]) -> bool {
        self.latest
            .as_ref()
            .map(Latest::block)
            .or_else(|| {
                self.inflight
                    .as_ref()
                    .filter(|attempt| attempt.revision == self.revision)
                    .map(|attempt| &attempt.snapshot.block)
            })
            .is_some_and(|block| {
                block.identity == identity && &block.bytes[BLOCK_HEADER_LEN..] == addresses
            })
    }
    /// Combine the verified source HELLO with the IP owner's current interface URLs.
    /// Preserve the original expiration; an address refresh cannot renew it.
    pub fn refresh<'address>(
        &mut self,
        announcement: PilsAnnouncement<'_, 'id>,
        ip_urls: impl Iterator<Item = &'address [u8]> + Clone,
        now: AbsoluteTime,
    ) -> Result<bool, Error> {
        if announcement.signature_profile() != self.profile {
            return Err(Error::Authentication);
        }
        let block = announcement.block();
        let identity = *announcement.identity();
        let original_bytes = block
            .len()
            .checked_sub(BLOCK_HEADER_LEN)
            .ok_or(Error::Truncated)?;
        if block.len() > self.limits.maximum_input_bytes
            || original_bytes > self.limits.maximum_address_bytes
        {
            return Err(Error::TooLarge);
        }
        let capacity = ip_urls.clone().try_fold(original_bytes, |n, url| {
            n.checked_add(url.len())
                .and_then(|n| n.checked_add(1))
                .ok_or(Error::Overflow)
        })?;
        if capacity > self.limits.maximum_address_bytes {
            return Err(Error::TooLarge);
        }
        // The signature fills the reserved header once this same block retires from SIGN.
        let mut bytes = self.buffer(
            BLOCK_HEADER_LEN
                .checked_add(capacity)
                .ok_or(Error::Overflow)?,
        )?;
        let (used, prefix, region) = {
            let (mut builder, _) =
                HelloBuilder::from_block(block, &mut bytes[BLOCK_HEADER_LEN..], self.limits)?;
            if identity.expiration() < now {
                return Err(Error::Timeout);
            }
            for address in ip_urls {
                builder.add_address(address)?;
            }
            let unsigned = builder.with_signature(
                identity.peer(),
                EddsaSignature::from_bytes([0; 64]),
                identity.expiration(),
            );
            let used = unsigned.block_len()?;
            if used > self.limits.maximum_input_bytes {
                return Err(Error::TooLarge);
            }
            unsigned.message_len()?;
            let prefix = unsigned.dht_prefix()?;
            if self.same(identity, builder.address_bytes()) {
                return Ok(false);
            }
            (used, prefix, unsigned.signed_payload(self.profile)?)
        };
        bytes.truncate(used);
        self.revision = self.revision.checked_add(1).ok_or(Error::Overflow)?;
        self.latest = Some(Latest::Prepared(Snapshot {
            block: Block {
                identity,
                bytes,
                prefix,
            },
            region,
        }));
        Ok(true)
    }
    /// Withdraw an announcement whose identity or address observation is no longer current.
    /// Keep any pending SIGN until its original completion or retirement.
    pub fn withdraw(&mut self) -> Result<(), Error> {
        self.revision = self.revision.checked_add(1).ok_or(Error::Overflow)?;
        self.latest = None;
        Ok(())
    }
    /// Only read the immutable prepared set; this does not admit a signature.
    pub fn request(&self, now: AbsoluteTime) -> Result<Option<SignRequest<'_, 'id>>, Error> {
        if self.inflight.is_some() {
            return Ok(None);
        }
        let Some(Latest::Prepared(snapshot)) = &self.latest else {
            return Ok(None);
        };
        let identity = snapshot.block.identity;
        if identity.expiration() < now {
            return Err(Error::Deadline);
        }
        Ok(Some(SignRequest {
            revision: self.revision,
            identity,
            region: &snapshot.region,
        }))
    }
    /// Call after the same SignRequest was really admitted to the shared Signer.
    /// The exact original set remains owned until that original operation retires.
    pub fn started(&mut self, revision: u64) -> Result<(), Error> {
        if self.inflight.is_some() || self.revision != revision {
            return Err(Error::StaleGeneration);
        }
        let Some(Latest::Prepared(snapshot)) = self
            .latest
            .take_if(|latest| matches!(latest, Latest::Prepared(_)))
        else {
            return Err(Error::StaleGeneration);
        };
        self.inflight = Some(Inflight { revision, snapshot });
        Ok(())
    }
    /// Only an actual matching Signature completion, after its copied frame is
    /// quiescent, can install a HELLO. Newer addresses do not borrow an old result.
    pub fn complete(
        &mut self,
        revision: u64,
        identity: Identity<'id>,
        peer: EddsaPublicKey,
        signature: EddsaSignature,
        now: AbsoluteTime,
    ) -> Result<bool, Error> {
        let attempt = self.inflight.as_mut().ok_or(Error::StaleGeneration)?;
        if attempt.revision != revision
            || attempt.snapshot.block.identity != identity
            || identity.peer() != peer
        {
            return Err(Error::StaleGeneration);
        }
        if revision != self.revision {
            self.inflight = None;
            return Ok(false);
        }
        peer.verify(SIGNATURE_PURPOSE, &attempt.snapshot.region, &signature)?;
        let expiration = identity.expiration();
        if expiration < now {
            return Err(Error::Timeout);
        }
        BlockHeader {
            peer,
            signature,
            expiration,
        }
        .encode(
            attempt
                .snapshot
                .block
                .bytes
                .first_chunk_mut()
                .ok_or(Error::StaleGeneration)?,
        );
        let attempt = self.inflight.take().ok_or(Error::StaleGeneration)?;
        self.latest = Some(Latest::Published(attempt.snapshot.block));
        Ok(true)
    }
    /// Retire this exact original failed/cancelled SIGN; never manufacture a result.
    pub fn abandon(&mut self, revision: u64) -> Result<(), Error> {
        if self
            .inflight
            .as_ref()
            .is_none_or(|s| s.revision != revision)
        {
            return Err(Error::StaleGeneration);
        }
        self.inflight = None;
        Ok(())
    }
    pub fn announcement(&self) -> Option<Announcement<'_>> {
        let Latest::Published(block) = self.latest.as_ref()? else {
            return None;
        };
        Some(Announcement {
            peer: block.identity.peer(),
            expiration: block.identity.expiration(),
            block: &block.bytes,
            prefix: &block.prefix,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_eddsa::EddsaPrivateKey;
    use gnunet_hello::Hello;
    use gnunet_pils::{
        Profile,
        client::{Client, Inbound, Instance},
    };
    use gnunet_wire::official::pils::{PEER_UPDATE_PREFIX, PeerUpdate};
    fn check(value: bool) -> Result<(), Error> {
        if value { Ok(()) } else { Err(Error::Conflict) }
    }
    #[test]
    fn original_signed_set_cannot_authorize_later_ip_addresses_or_extend_expiration()
    -> Result<(), Error> {
        for profile in [Profile::Reference029, Profile::ReferenceDeterministic] {
            check_signing_snapshot(profile)?;
        }
        Ok(())
    }

    fn check_signing_snapshot(profile: Profile) -> Result<(), Error> {
        let limits = Limits {
            maximum_input_bytes: 1024,
            maximum_address_bytes: 512,
            maximum_addresses: 16,
        };
        let key = EddsaPrivateKey::from_seed([7; 32]);
        let expiration = AbsoluteTime::from_micros(100);
        let mut base_bytes = [0; 256];
        let mut base = HelloBuilder::new(&mut base_bytes, limits);
        base.add_address(b"tcp://192.0.2.1:2086")?;
        let hello = base.sign(&key, expiration, profile.hello())?;
        let mut block = vec![0; hello.block_len()?];
        hello.encode_block(&mut block)?;
        let update = PeerUpdate {
            hash: base.address_hash(profile.hello()),
            block: &block,
        };
        let mut frame = vec![0; PEER_UPDATE_PREFIX + block.len()];
        update.encode(&mut frame)?;
        let mut instance = Instance::new();
        let mut client = Client::<1, 256, 1024>::new(&mut instance, profile, limits)?;
        let epoch = client.begin_connection(AbsoluteTime::from_micros(1))?;
        let mut scratch = [0; 512];
        let Inbound::Identity { identity, .. } = client.receive(
            epoch,
            &mut frame,
            &mut scratch,
            AbsoluteTime::from_micros(1),
        )?
        else {
            return Err(Error::Conflict);
        };
        let announcement = client.announcement().ok_or(Error::NotReady)?;
        // There is room for only the final block during the first refresh.
        let first_url = b"ip+udp://192.0.2.2:6666";
        let first_budget = core::mem::size_of::<OwnHello<'_>>() + block.len() + first_url.len() + 1;
        let mut own = OwnHello::new(limits, profile.hello(), first_budget)?;
        check(
            own.refresh(
                announcement,
                [first_url.as_slice()].into_iter(),
                AbsoluteTime::from_micros(expiration.as_micros() + 1),
            ) == Err(Error::Timeout)
                && own.latest.is_none(),
        )?;
        own.refresh(
            announcement,
            [first_url.as_slice()].into_iter(),
            AbsoluteTime::from_micros(2),
        )?;
        let (original_revision, original_signature) = {
            let original = own
                .request(AbsoluteTime::from_micros(2))?
                .ok_or(Error::NotReady)?;
            check(original.identity == identity)?;
            (
                original.revision,
                key.sign(SIGNATURE_PURPOSE, original.region)?,
            )
        };
        own.started(original_revision)?;
        own.maximum = 4096;
        own.refresh(
            announcement,
            [b"ip+udp://192.0.2.3:6666".as_slice()].into_iter(),
            AbsoluteTime::from_micros(3),
        )?;
        check(
            !own.complete(
                original_revision,
                identity,
                key.public_key(),
                original_signature,
                AbsoluteTime::from_micros(3),
            )? && own.announcement().is_none(),
        )?;
        let (revision, signature) = {
            let current = own
                .request(AbsoluteTime::from_micros(3))?
                .ok_or(Error::NotReady)?;
            check(current.revision != original_revision && current.identity == identity)?;
            (
                current.revision,
                key.sign(SIGNATURE_PURPOSE, current.region)?,
            )
        };
        own.started(revision)?;
        let prepared = own
            .inflight
            .as_ref()
            .ok_or(Error::NotReady)?
            .snapshot
            .block
            .bytes
            .as_ptr();
        let retained = own.retained()?;
        own.maximum = retained;
        if profile == Profile::ReferenceDeterministic {
            check(
                own.complete(
                    revision,
                    identity,
                    key.public_key(),
                    original_signature,
                    AbsoluteTime::from_micros(3),
                ) == Err(Error::Authentication),
            )?;
            check(own.announcement().is_none())?;
        }
        check(
            own.complete(
                revision,
                identity,
                key.public_key(),
                signature,
                AbsoluteTime::from_micros(expiration.as_micros() + 1),
            ) == Err(Error::Timeout),
        )?;
        check(own.announcement().is_none())?;
        check(own.complete(
            revision,
            identity,
            key.public_key(),
            signature,
            AbsoluteTime::from_micros(3),
        )?)?;
        check(own.retained()? == retained)?;
        check(own.announcement().ok_or(Error::NotReady)?.block.as_ptr() == prepared)?;
        own.maximum = 4096;
        let installed = Hello::parse_block(
            own.announcement().ok_or(Error::NotReady)?.block,
            &mut scratch,
            limits,
        )?;
        installed.verify_at(profile.hello(), AbsoluteTime::from_micros(3))?;
        check(installed.expiration() == expiration && installed.address_count() == 2)?;
        check(
            installed
                .addresses()
                .any(|a| a.as_bytes() == b"tcp://192.0.2.1:2086"),
        )?;
        check(
            installed
                .addresses()
                .any(|a| a.as_bytes() == b"ip+udp://192.0.2.3:6666"),
        )?;
        check(
            !installed
                .addresses()
                .any(|a| a.as_bytes() == b"ip+udp://192.0.2.2:6666"),
        )?;
        let published = own.announcement().ok_or(Error::NotReady)?;
        let frame = published.frame()?;
        let body = frame.slices()[1];
        check(core::ptr::eq(
            body,
            &published.block[published.block.len() - body.len()..],
        ))?;
        let mut message = vec![0; frame.encoded_len()];
        frame.encode(&mut message)?;
        let installed =
            Hello::parse_message(&message, Some(key.public_key()), &mut scratch, limits)?;
        installed.verify_at(profile.hello(), AbsoluteTime::from_micros(3))?;
        check(installed.expiration() == expiration && installed.address_count() == 2)?;
        // An actual later address snapshot immediately makes the old signed
        // set unavailable, including after its replacement SIGN fails/retire.
        own.refresh(
            announcement,
            [b"ip+udp://192.0.2.4:6666".as_slice()].into_iter(),
            AbsoluteTime::from_micros(4),
        )?;
        check(own.announcement().is_none())?;
        let failed_revision = own
            .request(AbsoluteTime::from_micros(4))?
            .ok_or(Error::NotReady)?
            .revision;
        own.started(failed_revision)?;
        own.abandon(failed_revision)?;
        check(own.announcement().is_none())?;
        own.refresh(
            announcement,
            [b"ip+udp://192.0.2.5:6666".as_slice()].into_iter(),
            AbsoluteTime::from_micros(5),
        )?;
        let (revision, signature) = {
            let request = own
                .request(AbsoluteTime::from_micros(5))?
                .ok_or(Error::NotReady)?;
            (
                request.revision,
                key.sign(SIGNATURE_PURPOSE, request.region)?,
            )
        };
        own.started(revision)?;
        check(own.announcement().is_none())?;
        check(
            own.complete(
                failed_revision,
                identity,
                key.public_key(),
                signature,
                AbsoluteTime::from_micros(5),
            ) == Err(Error::StaleGeneration),
        )?;
        check(own.announcement().is_none())?;
        check(
            own.complete(
                revision,
                identity,
                key.public_key(),
                signature,
                AbsoluteTime::from_micros(5),
            )? && own.announcement().is_some(),
        )?;
        let installed = Hello::parse_block(
            own.announcement().ok_or(Error::NotReady)?.block,
            &mut scratch,
            limits,
        )?;
        check(
            installed.expiration() == expiration
                && installed
                    .addresses()
                    .any(|a| a.as_bytes() == b"ip+udp://192.0.2.5:6666"),
        )?;
        // A new actual PILS PID withdraws even an installed announcement
        // before new addresses are available, releasing its retained block.
        own.withdraw()?;
        check(own.announcement().is_none() && own.latest.is_none())?;
        own.refresh(
            announcement,
            [b"ip+udp://192.0.2.6:6666".as_slice()].into_iter(),
            AbsoluteTime::from_micros(6),
        )?;
        let (retiring_revision, retiring_signature) = {
            let request = own
                .request(AbsoluteTime::from_micros(6))?
                .ok_or(Error::NotReady)?;
            (
                request.revision,
                key.sign(SIGNATURE_PURPOSE, request.region)?,
            )
        };
        own.started(retiring_revision)?;
        own.withdraw()?;
        check(own.inflight.is_some())?;
        // Recovering the same address bytes must not authorize the old SIGN.
        check(own.refresh(
            announcement,
            [b"ip+udp://192.0.2.6:6666".as_slice()].into_iter(),
            AbsoluteTime::from_micros(7),
        )?)?;
        check(!own.complete(
            retiring_revision,
            identity,
            key.public_key(),
            retiring_signature,
            AbsoluteTime::from_micros(7),
        )?)?;
        check(own.inflight.is_none() && own.announcement().is_none())?;
        check(
            own.request(AbsoluteTime::from_micros(7))?
                .is_some_and(|request| request.revision > retiring_revision),
        )?;
        Ok(())
    }
}
