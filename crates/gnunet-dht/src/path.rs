//! Official purpose-6 signed DHT paths, independent of network/session authority.
use gnunet_eddsa::{EddsaPublicKey, EddsaSignature};
use gnunet_hash::hash512;
use gnunet_types::{AbsoluteTime, Error};
use gnunet_wire::official::dht::{Path, PathElement};
/// Official GNUNET_SIGNATURE_PURPOSE_DHT_HOP.
pub const PURPOSE: u32 = 6;
/// Exact signed bytes, including purpose header.
pub const SIGNED_LEN: usize = 144;

const ORIGIN: [u8; 32] = [0; 32];
/// Encode the exact original signing region. This does not authorize a signer.
#[must_use]
pub fn region(
    payload_hash: &[u8; 64],
    expiration: u64,
    predecessor: &[u8; 32],
    successor: &[u8; 32],
) -> [u8; SIGNED_LEN] {
    let mut bytes = [0; SIGNED_LEN];
    bytes[..4].copy_from_slice(&(SIGNED_LEN as u32).to_be_bytes());
    bytes[4..8].copy_from_slice(&PURPOSE.to_be_bytes());
    bytes[8..16].copy_from_slice(&expiration.to_be_bytes());
    bytes[16..80].copy_from_slice(payload_hash);
    bytes[80..112].copy_from_slice(predecessor);
    bytes[112..].copy_from_slice(successor);
    bytes
}
/// An entry rejected during strict reverse path verification. The original
/// reason is retained: only Authentication identifies an invalid recorded
/// signature eligible for suffix recovery, never a provider/resource refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Failure {
    /// Zero-based rejected entry across the original PUT then GET paths.
    pub index: usize,
    /// Actual primitive/region error at that exact entry.
    pub reason: Error,
}

/// Borrowed signed path segments and the optional original truncation boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordedPath<'frame> {
    /// Predecessor before the first retained element.
    pub truncated: Option<&'frame [u8; 32]>,
    /// Entries traversed when storing the block.
    pub put: Path<'frame>,
    /// Entries traversed when returning the block.
    pub get: Path<'frame>,
}

impl<'frame> RecordedPath<'frame> {
    /// Number of recorded entries across both segments.
    #[must_use]
    pub const fn len(self) -> usize {
        self.put.len() + self.get.len()
    }

    /// Whether neither segment contains an entry.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.put.is_empty() && self.get.is_empty()
    }

    fn elements(self) -> impl DoubleEndedIterator<Item = PathElement<'frame>> {
        self.put.elements().chain(self.get.elements())
    }
}

/// Unverified fields borrowed from the same tracked PUT or RESULT frame.
#[derive(Debug)]
pub struct TrackedPath<'frame> {
    /// Exact block bytes named by the signatures.
    pub payload: &'frame [u8],
    /// Expiration named by the signatures.
    pub expiration: AbsoluteTime,
    /// Original recorded entries, excluding the actual sender.
    pub recorded: RecordedPath<'frame>,
    /// Separate signature carried by the actual sender.
    pub sender_signature: &'frame [u8; 64],
}

/// Peer identities and current time supplied by the receiving network owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiveContext<'peer> {
    /// Authenticated sender identity from the underlay.
    pub sender: &'peer [u8; 32],
    /// Local recipient identity used for this frame.
    pub recipient: &'peer [u8; 32],
    /// Current absolute time. Expiration equal to this instant remains valid.
    pub now: AbsoluteTime,
}

/// Verify recorded entries in reverse order, exactly binding payload hash,
/// expiration, original/truncated predecessor and final recipient. An entry's
/// identity is its signer, despite the legacy C field name `pred`.
/// Empty paths are valid empty evidence; no authenticated origin is implied.
/// This strict API rejects the entire path on any error and retains its reason;
/// it does not apply the routed-message suffix recovery policy.
pub fn verify(
    payload: &[u8],
    expiration: u64,
    truncated: Option<&[u8; 32]>,
    put: Path<'_>,
    get: Path<'_>,
    recipient: &[u8; 32],
) -> Result<(), Failure> {
    let recorded = RecordedPath {
        truncated,
        put,
        get,
    };
    if recorded.is_empty() {
        return Ok(());
    }
    verify_recorded(&hash512(payload), expiration, recorded, recipient)
}
pub(crate) fn verify_recorded(
    hash: &[u8; 64],
    expiration: u64,
    recorded: RecordedPath<'_>,
    recipient: &[u8; 32],
) -> Result<(), Failure> {
    let mut index = recorded.len();
    let mut entries = recorded.elements().rev().peekable();
    let mut successor = recipient;
    while let Some(entry) = entries.next() {
        index -= 1;
        let predecessor = entries
            .peek()
            .copied()
            .map(PathElement::signer)
            .or(recorded.truncated)
            .unwrap_or(&ORIGIN);
        let signer = entry.signer();
        if let Err(reason) = EddsaPublicKey::from_bytes(*signer).verify(
            PURPOSE,
            &region(hash, expiration, predecessor, successor),
            &EddsaSignature::from_bytes(*entry.signature()),
        ) {
            return Err(Failure { index, reason });
        }
        successor = signer;
    }
    Ok(())
}
/// Verify the separate last-sender signature and every preceding entry before
/// accepting an incoming tracked message. The actual underlay sender, recipient,
/// and expiry must be supplied by the service, not extracted as authority from
/// unsigned metadata. Expiration equal to `now` remains valid in GNUnet.
/// This strict proof API never truncates a path; every original cause propagates.
pub fn verify_incoming(path: &TrackedPath<'_>, context: ReceiveContext<'_>) -> Result<(), Error> {
    let verifier = IncomingVerifier::new(path, context)?;
    verifier.verify_sender(path.recorded)?;
    verifier
        .verify_recorded(path.recorded)
        .map_err(|failure| failure.reason)
}

struct IncomingVerifier<'frame, 'peer> {
    hash: [u8; 64],
    expiration: u64,
    signature: &'frame [u8; 64],
    context: ReceiveContext<'peer>,
}

impl<'frame, 'peer> IncomingVerifier<'frame, 'peer> {
    fn new(path: &TrackedPath<'frame>, context: ReceiveContext<'peer>) -> Result<Self, Error> {
        if path.expiration < context.now {
            return Err(Error::Stale);
        }
        Ok(Self {
            hash: hash512(path.payload),
            expiration: path.expiration.as_micros(),
            signature: path.sender_signature,
            context,
        })
    }

    fn verify_sender(&self, recorded: RecordedPath<'_>) -> Result<(), Error> {
        let predecessor = recorded
            .elements()
            .next_back()
            .map(PathElement::signer)
            .or(recorded.truncated)
            .unwrap_or(&ORIGIN);
        EddsaPublicKey::from_bytes(*self.context.sender).verify(
            PURPOSE,
            &region(
                &self.hash,
                self.expiration,
                predecessor,
                self.context.recipient,
            ),
            &EddsaSignature::from_bytes(*self.signature),
        )
    }

    fn verify_recorded(&self, recorded: RecordedPath<'_>) -> Result<(), Failure> {
        verify_recorded(&self.hash, self.expiration, recorded, self.context.sender)
    }
}
/// Original routed-message path selection after strict sender verification.
/// These borrowed bytes are metadata for the exact payload/expiry/peer inputs,
/// not reusable signing, source or remote-delivery authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceivedPath<'a> {
    /// Original boundary, or the exact signer of the last removed element.
    pub truncated: Option<[u8; 32]>,
    /// Retained original PUT elements, without re-signing or rewriting them.
    pub put: Path<'a>,
    /// Retained original GET elements; failure here removes every PUT element.
    pub get: Path<'a>,
    /// Number of original recorded elements removed; zero means unchanged.
    pub removed: usize,
    payload_hash: [u8; 64],
}

impl<'a> ReceivedPath<'a> {
    /// SHA-512 of the exact payload bound by the verified sender signature.
    #[must_use]
    pub const fn payload_hash(&self) -> &[u8; 64] {
        &self.payload_hash
    }

    /// Retain up to `maximum` newest recorded elements and their actual boundary.
    /// The separate sender signature is outside this limit. Retained signatures
    /// and the PUT/GET partition continue to refer to the original bytes.
    /// Obtain verified input with [`receive_incoming`].
    ///
    /// # Errors
    /// Reports overflow of the number of removed original elements.
    pub fn retain_newest(self, maximum: usize) -> Result<Self, Error> {
        let removed = (self.put.len() + self.get.len()).saturating_sub(maximum);
        if removed == 0 {
            return Ok(self);
        }
        let suffix = strip_prefix(self.put, self.get, removed)?;
        Ok(Self {
            truncated: Some(suffix.truncated),
            put: suffix.put,
            get: suffix.get,
            removed: self.removed.checked_add(removed).ok_or(Error::Overflow)?,
            ..self
        })
    }
}

/// Receive a tracked PUT/RESULT path using the protocol's suffix recovery rule.
/// The separate actual sender signature is verified first and is never salvaged.
/// Only an earlier recorded Authentication failure can discard that element and
/// its prefix. The already verified suffix retains its exact signature inputs;
/// all other errors propagate unchanged. The caller sets TRUNCATED when
/// `removed != 0` and then appends the original sender's signature/key to its
/// appropriate path, retaining the original peer identity.
pub fn receive_incoming<'frame>(
    path: &TrackedPath<'frame>,
    context: ReceiveContext<'_>,
) -> Result<ReceivedPath<'frame>, Error> {
    let verifier = IncomingVerifier::new(path, context)?;
    let recorded = path.recorded;
    verifier.verify_sender(recorded)?;
    let failure = match verifier.verify_recorded(recorded) {
        Ok(()) => {
            return Ok(ReceivedPath {
                truncated: recorded.truncated.copied(),
                put: recorded.put,
                get: recorded.get,
                removed: 0,
                payload_hash: verifier.hash,
            });
        }
        Err(failure) => failure,
    };
    if failure.reason != Error::Authentication {
        return Err(failure.reason);
    }
    // Reverse verification has checked every entry after the failure. The
    // removed signer's identity remains the predecessor of the first retained
    // entry (or of the sender if none remain), so those proofs need no recheck.
    let removed = failure.index + 1;
    let selected = strip_prefix(recorded.put, recorded.get, removed)?;
    Ok(ReceivedPath {
        truncated: Some(selected.truncated),
        put: selected.put,
        get: selected.get,
        removed,
        payload_hash: verifier.hash,
    })
}
/// Validated suffix metadata following the last invalid recorded entry. Calling
/// this does not erase the failure: the service explicitly chooses salvage and
/// carries the removed signer's identity as the new truncation boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Suffix<'a> {
    /// New boundary predecessor identity.
    pub truncated: [u8; 32],
    /// Remaining PUT path.
    pub put: Path<'a>,
    /// Remaining GET path.
    pub get: Path<'a>,
}
/// Retain only the verified suffix after a failure returned for these exact
/// paths. Non-Authentication reasons and out-of-range indexes fail. A Failure
/// value is diagnostic, not proof; the caller must rerun verification before
/// giving the suffix authority. `receive_incoming` performs that whole check.
pub fn suffix<'a>(put: Path<'a>, get: Path<'a>, failure: Failure) -> Result<Suffix<'a>, Error> {
    if failure.reason != Error::Authentication {
        return Err(failure.reason);
    }
    if failure.index >= put.len() + get.len() {
        return Err(Error::InvalidInput);
    }
    strip_prefix(put, get, failure.index + 1)
}

fn strip_prefix<'a>(put: Path<'a>, get: Path<'a>, removed: usize) -> Result<Suffix<'a>, Error> {
    let (truncated, put, get) = if removed <= put.len() {
        let (truncated, put) = put.drop_prefix(removed)?;
        (truncated, put, get)
    } else {
        let (truncated, get) = get.drop_prefix(removed - put.len())?;
        (truncated, Path::empty(), get)
    };
    Ok(Suffix {
        truncated: *truncated,
        put,
        get,
    })
}
