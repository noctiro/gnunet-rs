//! Official v0.29.1 PILS IPC. Decoding grants no identity or key authority.
use super::{Frame, HEADER_LEN, MessageHeader, MessageType, SignaturePurpose, message_type as mt};
use gnunet_types::Error;

const FEED_REQUEST_PREFIX: usize = HEADER_LEN + size_of::<u32>();
const PEER_UPDATE_HASH_END: usize = HEADER_LEN + size_of::<[u8; 64]>();

/// Bytes before the HELLO block in a peer update.
pub const PEER_UPDATE_PREFIX: usize = PEER_UPDATE_HASH_END + size_of::<u32>();
/// Fixed KEM/ECDH request and KEM result length.
pub const KEY_MESSAGE_LEN: usize = 40;
/// Fixed ECDH result length.
pub const ECDH_RESULT_LEN: usize = 72;
/// Fixed signature result length.
pub const SIGN_RESULT_LEN: usize = 104;

/// Complete FEED frame size for the given raw HELLO block size.
///
/// # Errors
/// Refuses a length outside the official frame width.
pub fn feed_request_len(block_bytes: usize) -> Result<usize, Error> {
    length(FEED_REQUEST_PREFIX, block_bytes)
}

/// Encode a FEED prefix and lend the exact final block region to the encoder.
/// The caller fills that region before sending the complete frame.
///
/// # Errors
/// Invalid lengths or short output leave the destination unchanged.
pub fn prepare_feed(block_bytes: usize, out: &mut [u8]) -> Result<&mut [u8], Error> {
    let n = feed_request_len(block_bytes)?;
    Ok(prepare_feed_body(prepare(mt::PILS_FEED_ADDRESSES, n, out)?))
}

fn prepare_feed_body(frame: &mut [u8]) -> &mut [u8] {
    let (prefix, body) = frame.split_at_mut(FEED_REQUEST_PREFIX);
    prefix[HEADER_LEN..].copy_from_slice(&(body.len() as u32).to_be_bytes());
    body
}

/// Complete standard SIGN request extent for a purpose region. This checks
/// the same nonempty payload and16-bit envelope used by normal serialization.
pub fn sign_request_len(region_bytes: usize) -> Result<usize, Error> {
    if region_bytes <= 8 {
        return Err(Error::InvalidInput);
    }
    length(8, region_bytes)
}

/// Checked PILS announcement prefix for encoding a HELLO directly in its frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerUpdatePrefix {
    header: MessageHeader,
    hash: [u8; 64],
}

impl PeerUpdatePrefix {
    /// Bind the address hash to the exact length of the HELLO block to encode.
    pub fn new(hash: [u8; 64], block_bytes: usize) -> Result<Self, Error> {
        let total = PEER_UPDATE_PREFIX
            .checked_add(block_bytes)
            .ok_or(Error::Overflow)?;
        Ok(Self {
            header: MessageHeader::from_total_size(mt::PILS_PEER_ID, total)?,
            hash,
        })
    }

    /// Total encoded length including the HELLO block.
    #[must_use]
    pub const fn encoded_len(self) -> usize {
        self.header.size()
    }

    /// Write the prefix and lend the exact final HELLO region to its encoder.
    /// Short output is refused before writing the prefix.
    pub fn prepare(self, out: &mut [u8]) -> Result<&mut [u8], Error> {
        let frame = out.get_mut(..self.encoded_len()).ok_or(Error::Capacity)?;
        let (prefix, block) = frame.split_at_mut(PEER_UPDATE_PREFIX);
        self.header.encode(prefix)?;
        prefix[HEADER_LEN..PEER_UPDATE_HASH_END].copy_from_slice(&self.hash);
        prefix[PEER_UPDATE_HASH_END..].copy_from_slice(&(block.len() as u32).to_be_bytes());
        Ok(block)
    }
}

/// Public peer update; the HELLO, hash and derived public key require verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerUpdate<'a> {
    /// Announced address hash, not the hash of the public identity.
    pub hash: [u8; 64],
    /// Exact raw HELLO block.
    pub block: &'a [u8],
}
impl<'a> PeerUpdate<'a> {
    /// Decode one exact current peer update.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        if Frame::decode(bytes)?.header().message_type() != mt::PILS_PEER_ID {
            return Err(Error::Unsupported);
        }
        let block = block(bytes, PEER_UPDATE_PREFIX, PEER_UPDATE_HASH_END)?;
        Ok(Self {
            hash: fixed(bytes, HEADER_LEN)?,
            block,
        })
    }
    /// Encode atomically, including the exact raw block length.
    pub fn encode(self, out: &mut [u8]) -> Result<usize, Error> {
        let prefix = PeerUpdatePrefix::new(self.hash, self.block.len())?;
        prefix.prepare(out)?.copy_from_slice(self.block);
        Ok(prefix.encoded_len())
    }
}

/// One public client request. Request numbers are connection-local.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request<'a> {
    /// Replace the current context using an unsigned raw HELLO address block.
    Feed {
        /// Raw HELLO block; its claimed peer/signature are not authority.
        block: &'a [u8],
    },
    /// Sign the exact GNUnet purpose region, without hashing it first.
    Sign {
        /// Original connection-local request number.
        request: u32,
        /// Complete size/purpose header and signed bytes.
        region: &'a [u8],
    },
    /// Decapsulate the official X25519 DHKEM encapsulation.
    Decapsulate {
        /// Original request number.
        request: u32,
        /// Raw Montgomery coordinate.
        encapsulation: [u8; 32],
    },
    /// Return the legacy SHA512(X25519) key material.
    Ecdh {
        /// Original request number.
        request: u32,
        /// Raw Montgomery public key.
        public: [u8; 32],
    },
}
impl<'a> Request<'a> {
    /// Decode one exact request, rejecting inconsistent purpose lengths safely.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        DecodedRequest::decode(bytes).map(DecodedRequest::into_request)
    }

    fn decode_frame(frame: Frame<'a>) -> Result<Self, Error> {
        let body = frame.payload();
        match frame.header().message_type() {
            mt::PILS_FEED_ADDRESSES => Ok(Self::Feed {
                block: block(body, size_of::<u32>(), 0)?,
            }),
            mt::PILS_SIGN_REQUEST => {
                let region = body.get(size_of::<u32>()..).ok_or(Error::Truncated)?;
                check_region(region)?;
                Ok(Self::Sign {
                    request: number(body, 0)?,
                    region,
                })
            }
            mt::PILS_KEM_DECAPS => {
                exact(body, KEY_MESSAGE_LEN - HEADER_LEN)?;
                Ok(Self::Decapsulate {
                    request: number(body, 32)?,
                    encapsulation: fixed(body, 0)?,
                })
            }
            mt::PILS_ECDH => {
                exact(body, KEY_MESSAGE_LEN - HEADER_LEN)?;
                Ok(Self::Ecdh {
                    request: number(body, 32)?,
                    public: fixed(body, 0)?,
                })
            }
            _ => Err(Error::Unsupported),
        }
    }

    /// Exact response extent for a key request. FEED has no direct reply.
    #[must_use]
    pub const fn reply_len(self) -> Option<usize> {
        match self {
            Self::Feed { .. } => None,
            Self::Sign { .. } => Some(SIGN_RESULT_LEN),
            Self::Decapsulate { .. } => Some(KEY_MESSAGE_LEN),
            Self::Ecdh { .. } => Some(ECDH_RESULT_LEN),
        }
    }
    /// Encode one complete frame; failed preflight preserves the whole output.
    pub fn encode(self, out: &mut [u8]) -> Result<usize, Error> {
        let (kind, n) = match self {
            Self::Feed { block } => (mt::PILS_FEED_ADDRESSES, feed_request_len(block.len())?),
            Self::Sign { region, .. } => {
                check_region(region)?;
                (mt::PILS_SIGN_REQUEST, sign_request_len(region.len())?)
            }
            Self::Decapsulate { .. } => (mt::PILS_KEM_DECAPS, KEY_MESSAGE_LEN),
            Self::Ecdh { .. } => (mt::PILS_ECDH, KEY_MESSAGE_LEN),
        };
        let b = prepare(kind, n, out)?;
        match self {
            Self::Feed { block } => prepare_feed_body(b).copy_from_slice(block),
            Self::Sign { request, region } => {
                b[4..8].copy_from_slice(&request.to_be_bytes());
                b[8..n].copy_from_slice(region);
            }
            Self::Decapsulate {
                request,
                encapsulation,
            } => {
                b[4..36].copy_from_slice(&encapsulation);
                b[36..40].copy_from_slice(&request.to_be_bytes());
            }
            Self::Ecdh { request, public } => {
                b[4..36].copy_from_slice(&public);
                b[36..40].copy_from_slice(&request.to_be_bytes());
            }
        }
        Ok(n)
    }
}

/// A PILS request checked against its complete official frame and payload layout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodedRequest<'a>(Request<'a>);

impl<'a> DecodedRequest<'a> {
    /// Validate both the common envelope and the PILS payload.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        Self::decode_frame(Frame::decode(bytes)?)
    }

    /// Validate the PILS payload of an already bounded common frame.
    pub fn decode_frame(frame: Frame<'a>) -> Result<Self, Error> {
        Request::decode_frame(frame).map(Self)
    }

    /// Exact response extent for a key request. FEED has no direct reply.
    #[must_use]
    pub const fn reply_len(self) -> Option<usize> {
        self.0.reply_len()
    }

    /// Expose the decoded fields for dispatch.
    #[must_use]
    pub const fn into_request(self) -> Request<'a> {
        self.0
    }
}

/// A server response. Key material borrows the original secret frame buffer;
/// callers must erase retained buffers when released. No Debug/Clone is provided.
pub enum Response<'a> {
    /// Public context announcement.
    PeerUpdate(PeerUpdate<'a>),
    /// Signature and the identity that actually signed it.
    Signature {
        /// Original request number.
        request: u32,
        /// Public peer identity.
        peer: [u8; 32],
        /// Exact Ed25519 signature, zero on reference crypto failure.
        signature: [u8; 64],
    },
    /// Official DHKEM secret, zero on reference crypto failure.
    Decapsulation {
        /// Original request number.
        request: u32,
        /// Borrowed secret bytes.
        key: &'a [u8; 32],
    },
    /// Legacy hashed DH material, zero on reference crypto failure.
    Ecdh {
        /// Original request number.
        request: u32,
        /// Borrowed secret bytes.
        key: &'a [u8; 64],
    },
}
impl<'a> Response<'a> {
    /// Decode one response. A structurally valid zero result is not crypto success.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        match Frame::decode(bytes)?.header().message_type() {
            mt::PILS_PEER_ID => Ok(Self::PeerUpdate(PeerUpdate::decode(bytes)?)),
            mt::PILS_SIGN_RESULT => {
                exact(bytes, SIGN_RESULT_LEN)?;
                Ok(Self::Signature {
                    request: number(bytes, 100)?,
                    peer: fixed(bytes, 4)?,
                    signature: fixed(bytes, 36)?,
                })
            }
            mt::PILS_DECAPS_RESULT => {
                exact(bytes, KEY_MESSAGE_LEN)?;
                Ok(Self::Decapsulation {
                    request: number(bytes, 36)?,
                    key: bytes[4..36].try_into().map_err(|_| Error::Malformed)?,
                })
            }
            mt::PILS_ECDH_RESULT => {
                exact(bytes, ECDH_RESULT_LEN)?;
                Ok(Self::Ecdh {
                    request: number(bytes, 68)?,
                    key: bytes[4..68].try_into().map_err(|_| Error::Malformed)?,
                })
            }
            _ => Err(Error::Unsupported),
        }
    }
    /// Encode into caller-owned storage; key bytes remain the caller's secret data.
    pub fn encode(self, out: &mut [u8]) -> Result<usize, Error> {
        let (kind, n) = match self {
            Self::PeerUpdate(update) => return update.encode(out),
            Self::Signature { .. } => (mt::PILS_SIGN_RESULT, SIGN_RESULT_LEN),
            Self::Decapsulation { .. } => (mt::PILS_DECAPS_RESULT, KEY_MESSAGE_LEN),
            Self::Ecdh { .. } => (mt::PILS_ECDH_RESULT, ECDH_RESULT_LEN),
        };
        let b = prepare(kind, n, out)?;
        match self {
            Self::Signature {
                request,
                peer,
                signature,
            } => {
                b[4..36].copy_from_slice(&peer);
                b[36..100].copy_from_slice(&signature);
                b[100..104].copy_from_slice(&request.to_be_bytes());
            }
            Self::Decapsulation { request, key } => {
                b[4..36].copy_from_slice(key);
                b[36..40].copy_from_slice(&request.to_be_bytes());
            }
            Self::Ecdh { request, key } => {
                b[4..68].copy_from_slice(key);
                b[68..72].copy_from_slice(&request.to_be_bytes());
            }
            Self::PeerUpdate(_) => return Err(Error::InvalidInput),
        }
        Ok(n)
    }
}
fn exact(bytes: &[u8], n: usize) -> Result<(), Error> {
    if bytes.len() == n {
        Ok(())
    } else {
        Err(Error::Malformed)
    }
}
fn fixed<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], Error> {
    bytes
        .get(offset..offset + N)
        .ok_or(Error::Truncated)?
        .try_into()
        .map_err(|_| Error::Truncated)
}
fn number(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(fixed(bytes, offset)?))
}
fn block(bytes: &[u8], prefix: usize, offset: usize) -> Result<&[u8], Error> {
    let b = bytes.get(prefix..).ok_or(Error::Truncated)?;
    if number(bytes, offset)? as usize != b.len() {
        return Err(Error::Malformed);
    }
    Ok(b)
}
fn length(prefix: usize, payload: usize) -> Result<usize, Error> {
    let n = prefix.checked_add(payload).ok_or(Error::Overflow)?;
    MessageHeader::from_total_size(mt::PILS_PEER_ID, n)?;
    Ok(n)
}
fn prepare(kind: MessageType, n: usize, out: &mut [u8]) -> Result<&mut [u8], Error> {
    let header = MessageHeader::from_total_size(kind, n)?;
    if out.len() < n {
        return Err(Error::Capacity);
    }
    header.encode(out)?;
    Ok(&mut out[..n])
}
fn check_region(region: &[u8]) -> Result<(), Error> {
    let purpose = SignaturePurpose::decode(region.get(..8).ok_or(Error::Truncated)?)?;
    purpose.validate_signed_size(region.len())
}
