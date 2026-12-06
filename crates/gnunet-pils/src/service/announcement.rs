//! Checked construction and storage of a complete PILS HELLO announcement.

use crate::{ActiveIdentity, EncodedStorage, HELLO_LIFETIME, Profile};
use gnunet_hello::{AddressSet, Hello, default_expiration};
use gnunet_types::Error;
use gnunet_wire::official::{AbsoluteTime, pils::PeerUpdatePrefix};

pub(super) struct Retained<A> {
    pub(super) frame: A,
    pub(super) renewal_at: AbsoluteTime,
}

pub(super) struct AnnouncementDraft<'a> {
    addresses: AddressSet<'a>,
    prefix: PeerUpdatePrefix,
}

impl<'a> AnnouncementDraft<'a> {
    pub(super) fn new(
        addresses: AddressSet<'a>,
        hash: [u8; 64],
        maximum: usize,
    ) -> Result<Self, Error> {
        let prefix = PeerUpdatePrefix::new(hash, addresses.block_len()?)?;
        if prefix.encoded_len() > maximum {
            return Err(Error::Capacity);
        }
        Ok(Self { addresses, prefix })
    }

    pub(super) fn sign(
        self,
        identity: &ActiveIdentity,
        profile: Profile,
        now: u64,
    ) -> Result<Announcement<'a>, Error> {
        let hello = self.addresses.sign(
            &identity.signing,
            default_expiration(AbsoluteTime::from_micros(now)),
            profile.hello(),
        )?;
        Ok(Announcement {
            hello,
            prefix: self.prefix,
        })
    }
}

pub(super) struct Announcement<'a> {
    hello: Hello<'a>,
    prefix: PeerUpdatePrefix,
}

impl Announcement<'_> {
    pub(super) fn encode(self, out: &mut [u8]) -> Result<usize, Error> {
        self.hello.encode_block(self.prefix.prepare(out)?)?;
        Ok(self.prefix.encoded_len())
    }

    pub(super) fn retain<A: EncodedStorage>(self) -> Result<Retained<A>, Error> {
        let expiration = self.hello.expiration();
        let renewal_at = if expiration.is_never() {
            expiration
        } else {
            AbsoluteTime::from_micros(expiration.as_micros() - HELLO_LIFETIME / 2)
        };
        Ok(Retained {
            frame: A::encode(self.prefix.encoded_len(), |out| self.encode(out))?,
            renewal_at,
        })
    }
}
