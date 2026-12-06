//! PILS announcement publication and request dispatch for a local authority.
#[cfg(feature = "alloc")]
use crate::storage::HeapBytes;
use crate::storage::InlineBytes;
use crate::{ActiveIdentity, EncodedStorage, MasterKey, Profile};
use gnunet_hello::{Hello, HelloBuilder, Limits};
use gnunet_types::Error;
#[cfg(feature = "shared-frame")]
use gnunet_wire::official::SharedFrame;
use gnunet_wire::official::{
    AbsoluteTime,
    pils::{DecodedRequest, PeerUpdate, Request, Response},
};
use zeroize::Zeroizing;
mod announcement;
mod fixed;
use announcement::{AnnouncementDraft, Retained};
pub use fixed::FixedService;

/// Observable result; encoded output does not imply host queue admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// Broadcast the retained announcement to every current subscriber.
    Broadcast {
        /// Whether the actual public identity changed.
        identity_changed: bool,
    },
    /// Official conditional profile suppresses an unchanged address set.
    Unchanged,
    /// Reply only to the original connection. Zero crypto results are explicit failures.
    Reply {
        /// Exact encoded length.
        len: usize,
        /// Original crypto error; zero result is sent as in the reference.
        crypto_error: Option<Error>,
    },
}

/// PILS service owner with inline announcement storage by default. `H` bounds
/// the retained public announcement. The host owns client queues and
/// secret-buffer erasure.
pub struct Service<const H: usize = 4096, A: EncodedStorage = InlineBytes<H>> {
    master: MasterKey,
    profile: Profile,
    identity: ActiveIdentity,
    hash: [u8; 64],
    announcement: Retained<A>,
    announcement_bytes: usize,
    limits: Limits,
}
/// PILS service owner with exact-length heap storage for each announcement.
#[cfg(feature = "alloc")]
pub type HeapService<const H: usize = 4096> = Service<H, HeapBytes>;
/// PILS service owner whose announcement can be queued without copying.
#[cfg(feature = "shared-frame")]
pub type SharedService<const H: usize = 4096> = Service<H, SharedFrame>;

impl<const H: usize> Service<H> {
    /// Start with the source's real empty-address identity and signed HELLO
    /// in allocation-free inline storage.
    pub fn new(
        master: MasterKey,
        profile: Profile,
        now: u64,
        limits: Limits,
    ) -> Result<Self, Error> {
        Self::build(master, profile, now, limits)
    }
}
#[cfg(feature = "alloc")]
impl<const H: usize> HeapService<H> {
    /// Start with the source's real empty-address identity and signed HELLO
    /// in exact-length heap storage. Allocation failure returns `Error::Capacity`.
    pub fn new_heap(
        master: MasterKey,
        profile: Profile,
        now: u64,
        limits: Limits,
    ) -> Result<Self, Error> {
        Self::build(master, profile, now, limits)
    }
}
#[cfg(feature = "shared-frame")]
impl<const H: usize> SharedService<H> {
    /// Initialize the original signed HELLO in immutable shareable storage.
    /// Allocation failure returns `Error::Capacity`.
    pub fn new_shared(
        master: MasterKey,
        profile: Profile,
        now: u64,
        limits: Limits,
    ) -> Result<Self, Error> {
        Self::build(master, profile, now, limits)
    }

    /// Borrow the current announcement's original allocation. A queued clone
    /// remains valid through later FEEDs and identity changes.
    #[must_use]
    pub const fn shared_announcement(&self) -> &SharedFrame {
        &self.announcement.frame
    }
}
impl<const H: usize, A: EncodedStorage> Service<H, A> {
    fn build(master: MasterKey, profile: Profile, now: u64, limits: Limits) -> Result<Self, Error> {
        let mut empty = [];
        let builder = HelloBuilder::new(&mut empty, limits);
        let addresses = builder.address_set();
        let hash = addresses.address_hash(profile.hello());
        let draft = AnnouncementDraft::new(addresses, hash, H)?;
        let identity = master.derive(&hash, profile)?;
        let announcement = draft.sign(&identity, profile, now)?.retain()?;
        Ok(Self {
            master,
            profile,
            identity,
            hash,
            announcement,
            announcement_bytes: H,
            limits,
        })
    }
    /// Current encoded public update. Hosts refresh it before serving new clients.
    #[must_use]
    pub fn announcement(&self) -> &[u8] {
        self.announcement.frame.bytes()
    }
    /// Tighten the complete announcement bound before giving this owner to a
    /// transport with a smaller frame or output budget.
    ///
    /// # Errors
    /// Returns `Capacity` and keeps the previous bound if the retained frame
    /// already exceeds `maximum_bytes`.
    pub fn limit_announcement_bytes(&mut self, maximum_bytes: usize) -> Result<(), Error> {
        if self.announcement().len() > maximum_bytes {
            return Err(Error::Capacity);
        }
        self.announcement_bytes = self.announcement_bytes.min(maximum_bytes);
        Ok(())
    }
    /// Absolute time to renew the retained HELLO, halfway through its signed lifetime.
    #[must_use]
    pub const fn renewal_at(&self) -> AbsoluteTime {
        self.announcement.renewal_at
    }
    /// Renew the retained address set when due, without deriving or changing the key.
    /// Returns whether a new frame was published. A failed renewal leaves the
    /// previous frame intact; the host must not replay an expired frame to a new client.
    pub fn renew_if_due(&mut self, now: AbsoluteTime) -> Result<bool, Error> {
        let due = self.renewal_at();
        if due.is_never() || now < due {
            return Ok(false);
        }
        let update = PeerUpdate::decode(self.announcement())?;
        let hello = Hello::parse_block_borrowing(update.block, &mut [], self.limits)?;
        self.announcement =
            AnnouncementDraft::new(hello.address_set(), self.hash, self.announcement_bytes)?
                .sign(&self.identity, self.profile, now.as_micros())?
                .retain()?;
        Ok(true)
    }
    /// Current key authority. Rotation requires old borrowers to be released first.
    #[must_use]
    pub const fn identity(&self) -> &ActiveIdentity {
        &self.identity
    }
    /// Current announced context hash.
    #[must_use]
    pub const fn address_hash(&self) -> [u8; 64] {
        self.hash
    }
    /// Construct a purpose-specific owner such as CORE/TCP without exporting the
    /// master seed. The callback's temporary active-seed borrow cannot escape;
    /// callers must erase any deliberate temporary copies in their constructors.
    pub fn with_active_seed<T>(&self, construct: impl FnOnce(&[u8; 32]) -> T) -> Result<T, Error> {
        self.master
            .with_active_seed(&self.hash, self.profile, construct)
    }
    /// Verify an announcement against the persisted master before using its identity.
    /// Scratch is public address storage and may change when verification fails.
    pub fn verify_update<'a>(
        &self,
        bytes: &[u8],
        scratch: &'a mut [u8],
        now: u64,
    ) -> Result<Hello<'a>, Error> {
        let update = PeerUpdate::decode(bytes)?;
        let hello = Hello::parse_block(update.block, scratch, self.limits)?;
        hello.verify_at_matching_address_hash(
            self.profile.hello(),
            AbsoluteTime::from_micros(now),
            &update.hash,
        )?;
        if self.master.derive(&update.hash, self.profile)?.public_key() != hello.peer() {
            return Err(Error::Authentication);
        }
        Ok(hello)
    }
    /// Process one original client request. Refusal preserves the current identity
    /// and announcement. FEED uses unsigned addresses, not its claimed key/signature.
    pub fn receive(
        &mut self,
        bytes: &[u8],
        scratch: &mut [u8],
        now: u64,
        out: &mut [u8],
    ) -> Result<Action, Error> {
        self.receive_request(DecodedRequest::decode(bytes)?, scratch, now, out)
    }

    /// Process a request already decoded at the transport boundary. Key replies
    /// write into the caller's original `out`; FEED uses only public scratch.
    pub fn receive_request(
        &mut self,
        request: DecodedRequest<'_>,
        scratch: &mut [u8],
        now: u64,
        out: &mut [u8],
    ) -> Result<Action, Error> {
        let request = request.into_request();
        let Request::Feed { block } = request else {
            return self.identity.reply(request, out);
        };
        let addresses = Hello::parse_block_borrowing(block, scratch, self.limits)?.address_set();
        let hash = addresses.address_hash(self.profile.hello());
        if self.profile == Profile::ReferenceDeterministic && hash == self.hash {
            return Ok(Action::Unchanged);
        }
        let draft = AnnouncementDraft::new(addresses, hash, self.announcement_bytes)?;
        let identity = (hash != self.hash)
            .then(|| self.master.derive(&hash, self.profile))
            .transpose()?;
        let next = draft
            .sign(
                identity.as_ref().unwrap_or(&self.identity),
                self.profile,
                now,
            )?
            .retain()?;
        let identity_changed = identity
            .as_ref()
            .is_some_and(|key| key.public_key() != self.identity.public_key());
        if let Some(identity) = identity {
            self.identity = identity;
        }
        self.hash = hash;
        self.announcement = next;
        Ok(Action::Broadcast { identity_changed })
    }
}

impl ActiveIdentity {
    fn reply(&self, request: Request<'_>, out: &mut [u8]) -> Result<Action, Error> {
        let len = request.reply_len().ok_or(Error::InvalidInput)?;
        let out = out.get_mut(..len).ok_or(Error::Capacity)?;
        match request {
            Request::Sign { request, region } => {
                let (signature, crypto_error) = match self.sign(region) {
                    Ok(sig) => (*sig.as_bytes(), None),
                    Err(e) => ([0; 64], Some(e)),
                };
                let len = Response::Signature {
                    request,
                    peer: *self.public_key().as_bytes(),
                    signature,
                }
                .encode(out)?;
                Ok(Action::Reply { len, crypto_error })
            }
            Request::Decapsulate {
                request,
                encapsulation,
            } => {
                let (key, crypto_error) = match self.decapsulate(encapsulation) {
                    Ok(k) => (k, None),
                    Err(e) => (Zeroizing::new([0; 32]), Some(e)),
                };
                let len = Response::Decapsulation { request, key: &key }.encode(out)?;
                Ok(Action::Reply { len, crypto_error })
            }
            Request::Ecdh { request, public } => {
                let (key, crypto_error) = match self.ecdh(public) {
                    Ok(k) => (k, None),
                    Err(e) => (Zeroizing::new([0; 64]), Some(e)),
                };
                let len = Response::Ecdh { request, key: &key }.encode(out)?;
                Ok(Action::Reply { len, crypto_error })
            }
            Request::Feed { .. } => Err(Error::InvalidInput),
        }
    }
}
