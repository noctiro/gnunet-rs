//! Full Elligator initial packet authentication. Replay/admission remain explicit.
use crate::{
    Identity, PeerId, identity,
    plaintext::Plaintext,
    wire::{self, Confirmation},
};
use core::num::NonZeroUsize;
use gnunet_session_crypto::{
    Prk,
    aead::Payload,
    elligator::{self, Representative},
    exchange::EcdhePublic,
    session,
    udp::{InitialView, PayloadKey},
};
use gnunet_types::{Entropy, Error};
use zeroize::Zeroize;
/// Fresh master retained for a packet; no implicit sequence/window authority.
pub struct InitialSecret {
    pub(crate) master: Prk,
    /// Exact public acknowledgement marker for this master.
    pub cmac: [u8; 64],
    /// Actual Elligator representative in the signed transcript.
    pub encapsulation: [u8; 32],
}
impl InitialSecret {
    /// Transfer the secret owner to an explicit session/admission owner. No key
    /// bytes or remote credit are exported; nonce/replay policy remains required.
    #[must_use]
    pub fn into_master(self) -> Prk {
        self.master
    }
}
/// Encrypt one already framed/padded body at serial0 after the full confirmation.
/// No state is committed by this function. The returned owner must be installed
/// before subsequent ACK input; packet storage/nonce lifecycle belong to sender.
pub fn seal(
    identity: &Identity,
    target: PeerId,
    monotonic: u64,
    body: &[u8],
    out: &mut [u8],
    entropy: &mut impl Entropy,
    attempts: NonZeroUsize,
) -> Result<(usize, InitialSecret), Error> {
    seal_packet(
        identity,
        target,
        monotonic,
        Some(body),
        out,
        entropy,
        attempts,
    )
}

/// Seal the prepared body in the sender's final packet allocation.
#[cfg(feature = "alloc")]
pub(crate) fn seal_in_place(
    identity: &Identity,
    target: PeerId,
    monotonic: u64,
    packet: &mut [u8],
    entropy: &mut impl Entropy,
    attempts: NonZeroUsize,
) -> Result<InitialSecret, Error> {
    seal_packet(identity, target, monotonic, None, packet, entropy, attempts)
        .map(|(_, secret)| secret)
}

fn seal_packet(
    identity: &Identity,
    target: PeerId,
    monotonic: u64,
    copy_body: Option<&[u8]>,
    out: &mut [u8],
    entropy: &mut impl Entropy,
    attempts: NonZeroUsize,
) -> Result<(usize, InitialSecret), Error> {
    let body = match copy_body {
        Some(body) => body,
        None => out.get(wire::INITIAL_PREFIX..).ok_or(Error::Capacity)?,
    };
    wire::Body::decode(body)?;
    let needed = wire::INITIAL_PREFIX
        .checked_add(body.len())
        .ok_or(Error::Overflow)?;
    let out = out.get_mut(..needed).ok_or(Error::Capacity)?;
    gnunet_session_crypto::gcm::validate_lengths(
        u64::try_from(needed - wire::PREFIX).map_err(|_| Error::Overflow)?,
        0,
    )?;
    let recipient = EcdhePublic::from_edwards(&target)?;
    let (enc, master) = elligator::encapsulate_random(recipient, entropy, attempts)?;
    let region = wire::handshake_region(identity.peer(), target, enc.as_bytes(), monotonic);
    let signature = identity.sign(33, &region)?;
    let cmac = session::udp_cmac(&master)?;
    let key = PayloadKey::derive(&master, 0)?;
    Confirmation {
        sender: identity.peer(),
        signature,
        monotonic,
    }
    .encode(&mut out[wire::PREFIX..])?;
    if let Some(body) = copy_body {
        out[wire::INITIAL_PREFIX..].copy_from_slice(body);
    }
    let tag = key.seal(Payload::in_place(&mut out[wire::PREFIX..]))?;
    out[..32].copy_from_slice(enc.as_bytes());
    out[32..wire::PREFIX].copy_from_slice(&tag);
    Ok((
        needed,
        InitialSecret {
            master,
            cmac,
            encapsulation: *enc.as_bytes(),
        },
    ))
}
/// Valid signature/AEAD plus owned secret, before replay/durable admission.
/// Payload scratch erases on every return/drop path and cannot outlive this guard.
pub struct Opened<'a> {
    /// Diagnostic copy of the authenticated confirmation. Changing this public
    /// copy does not change the immutable sender/receiver/timestamp binding used
    /// by the receive owner for admission.
    pub confirmation: Confirmation,
    authenticated_sender: PeerId,
    authenticated_receiver: PeerId,
    authenticated_monotonic: u64,
    packet_bytes: usize,
    secret: Option<InitialSecret>,
    plaintext: Plaintext<'a>,
}
impl<'scratch> Opened<'scratch> {
    /// Sender from the verified transcript. The public confirmation is only a
    /// diagnostic copy; changing it cannot change this immutable binding.
    #[must_use]
    pub const fn sender(&self) -> PeerId {
        self.authenticated_sender
    }
    /// Receiver bound by both the actual KEM owner and verified signature.
    #[must_use]
    pub const fn receiver(&self) -> PeerId {
        self.authenticated_receiver
    }
    /// Signed original timestamp, before any durable replay admission.
    #[must_use]
    pub const fn monotonic(&self) -> u64 {
        self.authenticated_monotonic
    }
    /// Actual original datagram extent, not a caller-supplied accounting value.
    #[must_use]
    pub const fn packet_bytes(&self) -> usize {
        self.packet_bytes
    }
    /// Exact following payload/control and padding, still before replay admission.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.plaintext.bytes()[wire::CONFIRMATION..]
    }
    /// Master acknowledgement marker, not proof of durable replay admission.
    #[must_use]
    pub fn cmac(&self) -> Option<&[u8; 64]> {
        self.secret.as_ref().map(|s| &s.cmac)
    }
    /// Transfer the authenticated secret after the caller's replay/durable gate.
    /// Dropping this guard still erases its complete used plaintext range.
    pub fn into_secret(self) -> Result<InitialSecret, Error> {
        self.secret.ok_or(Error::Stale)
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn into_parts(self) -> Result<(InitialSecret, Plaintext<'scratch>), Error> {
        Ok((self.secret.ok_or(Error::Stale)?, self.plaintext))
    }
}
/// Authenticate the exact receiver/enc/time transcript before exposing sender.
/// Basic length/resource refusals leave scratch unchanged. Authentication or body
/// failure erases only the used plaintext range; unrelated tail is untouched.
pub fn open<'a>(
    identity: &Identity,
    packet: &[u8],
    scratch: &'a mut [u8],
) -> Result<Opened<'a>, Error> {
    let view = InitialView::parse(packet)?;
    let n = view.ciphertext.len();
    if scratch.len() < n {
        return Err(Error::Capacity);
    }
    let master = match identity.initial(Representative::from_bytes(*view.enc)) {
        Ok(m) => m,
        Err(e) => {
            scratch[..n].zeroize();
            return Err(e);
        }
    };
    let cmac = session::udp_cmac(&master)?;
    let key = PayloadKey::derive(&master, 0)?;
    let plaintext = key.open(
        Payload::separate(view.ciphertext, &mut scratch[..n])?,
        view.tag,
    )?;
    let receiver = identity.peer();
    let plaintext = Plaintext::new(plaintext);
    let confirmation = Confirmation::decode(plaintext.bytes())?;
    let region = wire::handshake_region(
        confirmation.sender,
        receiver,
        view.enc,
        confirmation.monotonic,
    );
    identity::verify(confirmation.sender, 33, &region, confirmation.signature)?;
    wire::Body::decode(&plaintext.bytes()[wire::CONFIRMATION..])?;
    Ok(Opened {
        authenticated_sender: confirmation.sender,
        authenticated_receiver: receiver,
        authenticated_monotonic: confirmation.monotonic,
        packet_bytes: packet.len(),
        confirmation,
        secret: Some(InitialSecret {
            master,
            cmac,
            encapsulation: *view.enc,
        }),
        plaintext,
    })
}
