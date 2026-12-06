//! Official GNUnet v0.29.1 HELLO sets, binary messages, blocks and URLs.
//!
//! Parsing canonicalizes public addresses but grants no authority. The default
//! upstream compilation profile signs metadata with SHA512(empty), so even a
//! valid signature does **not** bind its address list. Select the signature
//! profile explicitly and inspect [`SignatureCoverage`] before using the result.
//! No communicator, peer admission, network connection or transport handshake is
//! implemented here. All storage, input limits and UTC times come from the caller.
//!
//! Values borrow canonical address bytes, never a private key. The slice-based
//! parsers can copy binary addresses into caller storage or borrow canonical input.
//! A live address borrow prevents the builder from moving its bytes:
//!
//! ```compile_fail,E0502
//! use gnunet_hello::{HelloBuilder, Limits};
//! let mut bytes = [0; 64];
//! let limits = Limits { maximum_input_bytes: 1024, maximum_address_bytes: 64, maximum_addresses: 4 };
//! let mut builder = HelloBuilder::new(&mut bytes, limits);
//! builder.add_address(b"a://first").unwrap();
//! let address = builder.addresses().next().unwrap();
//! builder.add_address(b"z://second").unwrap();
//! assert_eq!(address.as_bytes(), b"a://first");
//! ```
//!
//! Ending the borrow permits the same storage to be changed and reused:
//!
//! ```
//! use gnunet_hello::{HelloBuilder, Limits};
//! let mut bytes = [0; 64];
//! let limits = Limits { maximum_input_bytes: 1024, maximum_address_bytes: 64, maximum_addresses: 4 };
//! {
//!     let mut builder = HelloBuilder::new(&mut bytes, limits);
//!     builder.add_address(b"a://first").unwrap();
//!     { let address = builder.addresses().next().unwrap(); assert_eq!(address.as_bytes(), b"a://first"); }
//!     builder.add_address(b"z://second").unwrap();
//! }
//! bytes.fill(0);
//! assert_eq!(HelloBuilder::new(&mut bytes, limits).address_count(), 0);
//! ```
//!
//! A parsed value likewise keeps its scratch storage borrowed:
//!
//! ```compile_fail,E0499
//! use gnunet_hello::{Hello, Limits};
//! let mut input = [0; 110];
//! input[104..].copy_from_slice(b"a://x\0");
//! let limits = Limits { maximum_input_bytes: 1024, maximum_address_bytes: 64, maximum_addresses: 4 };
//! let mut scratch = [0; 64];
//! let hello = Hello::parse_block(&input, &mut scratch, limits).unwrap();
//! scratch.fill(0);
//! assert_eq!(hello.address_bytes(), b"a://x\0");
//! ```
//!
//! Input metadata and addresses are copied, so the input may disappear before the
//! parsed value. Once that value's borrow ends, its scratch storage is reusable:
//!
//! ```
//! use gnunet_hello::{Hello, Limits};
//! let limits = Limits { maximum_input_bytes: 1024, maximum_address_bytes: 64, maximum_addresses: 4 };
//! let mut scratch = [0; 64];
//! {
//!     let hello = {
//!         let mut input = [0; 110];
//!         input[104..].copy_from_slice(b"a://x\0");
//!         Hello::parse_block(&input, &mut scratch, limits).unwrap()
//!     };
//!     assert_eq!(hello.address_bytes(), b"a://x\0");
//! }
//! scratch.fill(0);
//! assert!(scratch.iter().all(|byte| *byte == 0));
//! ```
//!
//! Verification authority cannot be manufactured from an unverified value:
//!
//! ```compile_fail,E0451
//! use gnunet_hello::{AbsoluteTime, Hello, Limits, SignatureCoverage, VerifiedHello};
//! let input = [0; 104];
//! let limits = Limits { maximum_input_bytes: 104, maximum_address_bytes: 0, maximum_addresses: 0 };
//! let mut scratch = [];
//! let hello = Hello::parse_block(&input, &mut scratch, limits).unwrap();
//! let forged = VerifiedHello { hello, coverage: SignatureCoverage::MetadataOnly, checked_at: AbsoluteTime::UNIX_EPOCH };
//! assert_eq!(forged.checked_at(), AbsoluteTime::UNIX_EPOCH);
//! ```
//!
//! Signing borrows only public address storage after the operation; the private
//! key can be dropped before the signature is checked:
//!
//! ```
//! use gnunet_eddsa::EddsaPrivateKey;
//! use gnunet_hello::{AbsoluteTime, HelloBuilder, Limits, SignatureCoverage, SignatureProfile};
//! let mut bytes = [0; 64];
//! let limits = Limits { maximum_input_bytes: 1024, maximum_address_bytes: 64, maximum_addresses: 4 };
//! let mut builder = HelloBuilder::new(&mut bytes, limits);
//! builder.add_address(b"a://first").unwrap();
//! let hello = {
//!     let key = EddsaPrivateKey::from_seed([7; 32]);
//!     builder.sign(&key, AbsoluteTime::NEVER, SignatureProfile::Gnunet029).unwrap()
//! };
//! let verified = hello.verify_at(SignatureProfile::Gnunet029, AbsoluteTime::UNIX_EPOCH).unwrap();
//! assert_eq!(verified.coverage(), SignatureCoverage::MetadataOnly);
//! assert_eq!(verified.hello(), hello);
//! ```
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

mod address;
mod binary;
mod dht;
#[cfg(feature = "alloc")]
mod order;
mod url;
mod workspace;
pub use address::{AddAddress, Address, AddressSet, Addresses, HelloBuilder, address_to_prefix};
use binary::{BODY_HEADER_LEN, Binary, MESSAGE_PREFIX_LEN, PEER_LEN};
pub use binary::{BlockHeader, replace_message_signature};
#[cfg(feature = "alloc")]
pub use binary::{NormalizedMessage, canonical_block};
pub use dht::DhtPrefix;
use gnunet_eddsa::{EddsaPublicKey, EddsaSignature};
use gnunet_types::Error;
pub use gnunet_wire::official::{AbsoluteTime, RelativeTime};
use gnunet_wire::official::{Frame, MessageHeader, message_type};
use sha2::{Digest, Sha512};
pub use workspace::Scratch;
#[cfg(feature = "alloc")]
pub use workspace::{Workspace, WorkspaceError};

/// Public peer32, EdDSA signature64, expiration64.
pub const BLOCK_HEADER_LEN: usize = PEER_LEN + BODY_HEADER_LEN;
/// Common header4, reserved16, count16 and the complete block header.
pub const MESSAGE_FIXED_LEN: usize = MESSAGE_PREFIX_LEN + BLOCK_HEADER_LEN;
/// Common header4, reserved16, count16, signature64 and expiration64.
pub const DHT_MESSAGE_FIXED_LEN: usize = MESSAGE_PREFIX_LEN + BODY_HEADER_LEN;
/// Official `GNUNET_SIGNATURE_PURPOSE_HELLO`.
pub const SIGNATURE_PURPOSE: u32 = 7;
/// Purpose8, expiration8 and SHA512 address hash64.
pub const SIGNED_PAYLOAD_LEN: usize = 80;
/// Official default HELLO lifetime: two days, in microseconds.
pub const ADDRESS_EXPIRATION: RelativeTime = RelativeTime::from_micros(172_800_000_000);

/// Finite caller resource and work limits; no process-wide default is assumed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Maximum complete block, frame or textual URL input inspected by a parser.
    pub maximum_input_bytes: usize,
    /// Maximum canonical NUL-delimited bytes retained in caller storage.
    pub maximum_address_bytes: usize,
    /// Maximum unique addresses. Fixed storage may need quadratic work to insert them.
    pub maximum_addresses: usize,
}
impl Limits {
    fn check_input(self, input: &[u8]) -> Result<(), Error> {
        if input.len() > self.maximum_input_bytes {
            return Err(Error::Capacity);
        }
        Ok(())
    }
}

/// Exact official `HELLO_DETERMINISTIC_PID_DERIVATION` compilation alternatives.
/// This is explicit: verification never tries a weaker profile after failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureProfile {
    /// Normal v0.29.1 build: addresses are omitted from the hash input.
    Gnunet029,
    /// Official conditional build: hash canonical NUL-terminated addresses.
    DeterministicPidDerivation,
}
impl SignatureProfile {
    /// Parse the configured remote signature coverage, independently of local key derivation.
    pub fn from_label(label: &[u8]) -> Result<Self, Error> {
        match label {
            b"reference029" | b"reference-0.29.1" => Ok(Self::Gnunet029),
            b"deterministic" | b"reference-deterministic" => Ok(Self::DeterministicPidDerivation),
            _ => Err(Error::InvalidInput),
        }
    }

    /// What a successful signature can authenticate under this profile.
    #[must_use]
    pub const fn coverage(self) -> SignatureCoverage {
        match self {
            Self::Gnunet029 => SignatureCoverage::MetadataOnly,
            Self::DeterministicPidDerivation => SignatureCoverage::MetadataAndAddresses,
        }
    }
    fn hash(self, addresses: &[u8]) -> [u8; 64] {
        let input: &[u8] = match self {
            Self::Gnunet029 => &[],
            Self::DeterministicPidDerivation => addresses,
        };
        Sha512::digest(input).into()
    }
}
/// The precise fields authenticated by the selected official signature profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureCoverage {
    /// Peer identity and expiration; addresses remain unauthenticated claims.
    MetadataOnly,
    /// Peer identity, expiration and the canonical complete address set.
    MetadataAndAddresses,
}

/// Canonical HELLO bytes and public metadata, with no signature or time authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Hello<'a> {
    header: BlockHeader,
    addresses: AddressSet<'a>,
}
impl<'a> Hello<'a> {
    /// Parse a raw block and normalize its addresses into caller storage.
    /// Duplicate and invalid addresses fail; failed parsing may change scratch storage.
    pub fn parse_block(input: &[u8], storage: &'a mut [u8], limits: Limits) -> Result<Self, Error> {
        Binary::block(input, limits)?.copy_into(storage, limits)
    }
    /// Parse a raw block, borrowing canonical addresses from the input.
    /// Only unordered addresses require normalization into `storage`.
    ///
    /// # Errors
    /// Refuses invalid or duplicate addresses, caller limits, and insufficient
    /// storage for unordered input.
    pub fn parse_block_borrowing(
        input: &'a [u8],
        storage: &'a mut [u8],
        limits: Limits,
    ) -> Result<Self, Error> {
        let binary = Binary::block(input, limits)?;
        if let Some(hello) = binary.canonical(limits)? {
            return Ok(hello);
        }
        Ok(binary
            .normalize_into(storage, limits)?
            .finish(binary.header))
    }
    /// Parse exactly one HELLO_URI or DHT_P2P_HELLO frame.
    ///
    /// As in the normal C parser, reserved/count fields are ignored; actual
    /// addresses determine the set. DHT messages require an external claimed peer.
    /// This structural operation does not verify it or compare expiration to UTC.
    pub fn parse_message(
        input: &[u8],
        claimed_peer: Option<EddsaPublicKey>,
        storage: &'a mut [u8],
        limits: Limits,
    ) -> Result<Self, Error> {
        Binary::message(input, claimed_peer, limits)?.copy_into(storage, limits)
    }
    /// Parse an official `gnunet://hello/` URL without authenticating it.
    /// Text follows the C encoding, including literal `+` during decoding.
    pub fn parse_url(input: &[u8], storage: &'a mut [u8], limits: Limits) -> Result<Self, Error> {
        url::parse(input, storage, limits)
    }
    /// Claimed public identity; use signature verification before attributing metadata.
    #[must_use]
    pub const fn peer(self) -> EddsaPublicKey {
        self.header.peer
    }
    /// Signature bytes, without a validity claim.
    #[must_use]
    pub const fn signature(self) -> EddsaSignature {
        self.header.signature
    }
    /// Absolute microsecond expiration, including the never sentinel.
    #[must_use]
    pub const fn expiration(self) -> AbsoluteTime {
        self.header.expiration
    }
    /// Unique canonical address count; raw blocks may exceed a message's 16-bit count.
    #[must_use]
    pub const fn address_count(self) -> usize {
        self.addresses.len()
    }
    /// Canonical descending NUL-delimited address bytes.
    #[must_use]
    pub const fn address_bytes(self) -> &'a [u8] {
        self.addresses.as_bytes()
    }
    /// Borrow the checked addresses without their block metadata.
    #[must_use]
    pub const fn address_set(self) -> AddressSet<'a> {
        self.addresses
    }
    /// Iterate over public address claims in reference canonical order.
    #[must_use]
    pub fn addresses(self) -> Addresses<'a> {
        self.addresses.addresses()
    }
    /// Copy the already canonical set into builder storage, leaving metadata in this HELLO.
    ///
    /// # Errors
    /// Insufficient storage or stricter address limits leave the destination unchanged.
    pub fn to_builder<'b>(
        self,
        storage: &'b mut [u8],
        limits: Limits,
    ) -> Result<HelloBuilder<'b>, Error> {
        let used = self.address_bytes().len();
        if used > storage.len().min(limits.maximum_address_bytes)
            || self.address_count() > limits.maximum_addresses
        {
            return Err(Error::Capacity);
        }
        storage[..used].copy_from_slice(self.address_bytes());
        Ok(HelloBuilder {
            storage,
            used,
            count: self.address_count(),
            limits,
        })
    }
    /// Compute the hash that the selected official C profile signs.
    #[must_use]
    pub fn address_hash(self, profile: SignatureProfile) -> [u8; 64] {
        self.addresses.address_hash(profile)
    }
    /// Exact purpose7 region; public and suitable for independent reference comparison.
    pub fn signed_payload(
        self,
        profile: SignatureProfile,
    ) -> Result<[u8; SIGNED_PAYLOAD_LEN], Error> {
        signed_payload(self.expiration(), &self.address_hash(profile))
    }
    /// Check the ordinary Ed25519 signature without consulting a clock.
    pub fn verify_signature(self, profile: SignatureProfile) -> Result<SignatureCoverage, Error> {
        self.verify_signature_over_hash(&self.address_hash(profile))?;
        Ok(profile.coverage())
    }
    fn verify_signature_over_hash(self, address_hash: &[u8; 64]) -> Result<(), Error> {
        self.peer().verify(
            SIGNATURE_PURPOSE,
            &signed_payload(self.expiration(), address_hash)?,
            &self.signature(),
        )
    }
    /// Check signature, then reject expiration strictly earlier than `now`.
    /// A successful result records this observation time; it is not a lasting dial capability.
    pub fn verify_at(
        self,
        profile: SignatureProfile,
        now: AbsoluteTime,
    ) -> Result<VerifiedHello<'a>, Error> {
        self.check_at(profile, now, None)
    }
    /// Check the signature and expiration, then require the matching announced address hash.
    /// Both checks use the hash computed under `profile` from this HELLO. Coverage is
    /// unchanged: a metadata-only profile still does not authenticate any address.
    ///
    /// # Errors
    /// Returns a signature error, then `Timeout` for expiration before `now`, or
    /// `Authentication` if the announced hash differs.
    pub fn verify_at_matching_address_hash(
        self,
        profile: SignatureProfile,
        now: AbsoluteTime,
        announced_hash: &[u8; 64],
    ) -> Result<VerifiedHello<'a>, Error> {
        self.check_at(profile, now, Some(announced_hash))
    }
    fn check_at(
        self,
        profile: SignatureProfile,
        now: AbsoluteTime,
        announced_hash: Option<&[u8; 64]>,
    ) -> Result<VerifiedHello<'a>, Error> {
        let address_hash = self.address_hash(profile);
        self.verify_signature_over_hash(&address_hash)?;
        if self.expiration() < now {
            return Err(Error::Timeout);
        }
        if announced_hash.is_some_and(|hash| *hash != address_hash) {
            return Err(Error::Authentication);
        }
        Ok(VerifiedHello {
            hello: self,
            coverage: profile.coverage(),
            checked_at: now,
        })
    }
    /// Raw block byte length.
    pub fn block_len(self) -> Result<usize, Error> {
        self.addresses.block_len()
    }
    /// HELLO_URI frame length, rejecting official 16-bit count or total-size overflow.
    pub fn message_len(self) -> Result<usize, Error> {
        self.frame_len(MESSAGE_FIXED_LEN, message_type::HELLO_URI)
    }
    /// DHT message length, rejecting official framing overflow.
    pub fn dht_message_len(self) -> Result<usize, Error> {
        Ok(DhtPrefix::header(self.address_count(), self.address_bytes().len())?.size())
    }
    /// Prepare the framing prefix for this HELLO's encoded raw block.
    ///
    /// # Errors
    /// Rejects an address count or complete frame exceeding the wire width.
    pub fn dht_prefix(self) -> Result<DhtPrefix, Error> {
        DhtPrefix::new(self.address_count(), self.address_bytes().len())
    }
    fn frame_len(
        self,
        fixed: usize,
        kind: gnunet_wire::official::MessageType,
    ) -> Result<usize, Error> {
        u16::try_from(self.address_count()).map_err(|_| Error::TooLarge)?;
        let n = fixed
            .checked_add(self.address_bytes().len())
            .ok_or(Error::Overflow)?;
        MessageHeader::from_total_size(kind, n)?;
        Ok(n)
    }
    /// Encode a raw block; refusal leaves the complete output slice unchanged.
    pub fn encode_block(self, output: &mut [u8]) -> Result<usize, Error> {
        let n = self.block_len()?;
        if output.len() < n {
            return Err(Error::Capacity);
        }
        self.header
            .encode(output.first_chunk_mut().ok_or(Error::Capacity)?);
        output[BLOCK_HEADER_LEN..n].copy_from_slice(self.address_bytes());
        Ok(n)
    }
    /// Encode HELLO_URI with zero reserved bits and the true canonical count.
    pub fn encode_message(self, output: &mut [u8]) -> Result<usize, Error> {
        let n = self.message_len()?;
        if output.len() < n {
            return Err(Error::Capacity);
        }
        MessageHeader::from_total_size(message_type::HELLO_URI, n)?.encode(output)?;
        output[4..6].fill(0);
        output[6..8].copy_from_slice(&(self.address_count() as u16).to_be_bytes());
        self.encode_block(&mut output[MESSAGE_PREFIX_LEN..n])?;
        Ok(n)
    }
    /// Encode direct DHT HELLO, whose claimed peer identity is carried externally.
    pub fn encode_dht_message(self, output: &mut [u8]) -> Result<usize, Error> {
        let n = self.dht_message_len()?;
        if output.len() < n {
            return Err(Error::Capacity);
        }
        self.dht_prefix()?.encode(output);
        self.header
            .encode_body(&mut output[MESSAGE_PREFIX_LEN..DHT_MESSAGE_FIXED_LEN]);
        output[DHT_MESSAGE_FIXED_LEN..n].copy_from_slice(self.address_bytes());
        Ok(n)
    }
    /// Number of bytes in the canonical textual URL, without a NUL terminator.
    pub fn url_len(self) -> Result<usize, Error> {
        url::length(self)
    }
    /// Write canonical uppercase Crockford and C-compatible percent encoding.
    /// Refusal leaves output unchanged. The URL may not roundtrip a body containing
    /// spaces: C formats them as `+` and parses `+` literally.
    pub fn write_url(self, output: &mut [u8]) -> Result<&str, Error> {
        url::write(self, output)
    }
}

/// A signature checked at one explicit UTC value, with precisely stated coverage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedHello<'a> {
    hello: Hello<'a>,
    coverage: SignatureCoverage,
    checked_at: AbsoluteTime,
}
impl<'a> VerifiedHello<'a> {
    /// Public structured bytes; extracting them does not extend their lifetime validity.
    #[must_use]
    pub const fn hello(self) -> Hello<'a> {
        self.hello
    }
    /// Whether the address list itself is authenticated.
    #[must_use]
    pub const fn coverage(self) -> SignatureCoverage {
        self.coverage
    }
    /// Caller-provided UTC instant at which expiration was checked.
    #[must_use]
    pub const fn checked_at(self) -> AbsoluteTime {
        self.checked_at
    }
}

/// Add the official default two-day lifetime, saturating to GNUnet's never sentinel.
#[must_use]
pub const fn default_expiration(now: AbsoluteTime) -> AbsoluteTime {
    AbsoluteTime::from_micros(
        now.as_micros()
            .saturating_add(ADDRESS_EXPIRATION.as_micros()),
    )
}

/// Official persistence helper semantics, after safe exact frame validation.
/// HELLO_URI with no addresses yields zero; an empty DHT message retains its expiry.
/// This helper never verifies a signature and must not authorize a peer.
pub fn message_expiration(input: &[u8]) -> Result<AbsoluteTime, Error> {
    let frame = Frame::decode(input)?;
    if frame.header().message_type() == message_type::HELLO_URI {
        if input.len() < MESSAGE_FIXED_LEN {
            return Err(Error::Truncated);
        }
        if input.len() == MESSAGE_FIXED_LEN {
            return Ok(AbsoluteTime::UNIX_EPOCH);
        }
        AbsoluteTime::decode(&input[104..112])
    } else if frame.header().message_type() == message_type::DHT_P2P_HELLO {
        if input.len() < DHT_MESSAGE_FIXED_LEN {
            return Err(Error::Truncated);
        }
        AbsoluteTime::decode(&input[72..80])
    } else {
        Err(Error::Unsupported)
    }
}
fn signed_payload(
    expiration: AbsoluteTime,
    hash: &[u8; 64],
) -> Result<[u8; SIGNED_PAYLOAD_LEN], Error> {
    let mut result = [0; SIGNED_PAYLOAD_LEN];
    gnunet_wire::official::hello::encode_signed_payload(expiration, hash, &mut result)?;
    Ok(result)
}
