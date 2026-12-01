//! Authentication and an exclusive, cancellable BOX commit plan.
use super::{
    MAX_PACKET_BYTES, Payload, ReceiveEffects, ReceiveLayout, Received, Receiver, RekeyPlan,
    SelectorChanges, Window,
    keys::{Position, Refill},
};
use crate::{
    Identity,
    plaintext::Plaintext,
    wire::{Ack, Body, Control},
};
use alloc::vec::Vec;
use gnunet_session_crypto::{
    aead::Payload as CipherPayload,
    udp::{BoxView, PayloadKey},
};
use gnunet_types::Error;

/// Fully authenticated BOX and reserved effects, before KID/window admission.
/// Holds the exclusive original receiver borrow: no other receive, key pruning or
/// close can invalidate this plan. Dropping it preserves the original KID and
/// erases the used scratch and any newly prepared master. This guard never
/// lends payload or ACKs before commit.
#[must_use = "Commit after external admission succeeds, or drop to refuse without consuming the KID"]
pub struct PreparedBox<'receiver, 'scratch> {
    receiver: &'receiver mut Receiver,
    window: usize,
    slot: Position,
    bytes: u64,
    retire: bool,
    victims: [Option<usize>; 2],
    refill: Option<Refill>,
    rekey: Option<Window>,
    payload: Payload<'scratch>,
    effects: ReceiveEffects,
}
impl core::fmt::Debug for PreparedBox<'_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedBox").finish_non_exhaustive()
    }
}
impl PreparedBox<'_, '_> {
    /// Dimensions of the message and ACK effects to be published.
    #[must_use]
    pub fn layout(&self) -> ReceiveLayout {
        self.effects.layout(&self.payload)
    }

    /// Exact selector membership changes if this BOX commits. An ordinary
    /// consumed KID stays cached for replay detection and returns no change.
    #[must_use]
    pub fn selector_changes(&self) -> Option<SelectorChanges<'_>> {
        if !self.retire && self.refill.is_none() && self.rekey.is_none() {
            return None;
        }
        let [first, second] = self.receiver.victim_keys(self.victims);
        let original = &self.receiver.windows[self.window];
        let (pruned, refill) = if self.retire {
            (original.keys.records(), &[][..])
        } else if let Some(plan) = self.refill.as_ref() {
            plan.edits(&original.keys)
        } else {
            (&[][..], &[][..])
        };
        Some(SelectorChanges {
            removed: [first, second, pruned],
            added: [
                refill,
                self.rekey
                    .as_ref()
                    .map_or(&[], |window| window.keys.records()),
            ],
        })
    }

    /// Commit this BOX and return an independently owned message.
    ///
    /// # Errors
    /// A message allocation failure leaves the KID and windows unchanged.
    pub fn commit(self) -> Result<Received, Error> {
        Received::capture(self.layout().message_bytes(), |output| {
            self.commit_into(output)
        })
    }

    /// Consume the KID, then append the application message to reserved output.
    /// The caller owns the appended bytes. The used scratch is erased on return.
    ///
    /// # Errors
    /// Insufficient spare output capacity refuses without consuming the KID or
    /// changing the output. Commit performs no allocations.
    pub fn commit_into(self, output: &mut Vec<u8>) -> Result<ReceiveEffects, Error> {
        self.payload
            .check_capacity(output.capacity() - output.len())?;
        let Self {
            receiver,
            window,
            slot,
            bytes,
            retire,
            victims,
            refill,
            rekey,
            payload,
            effects,
        } = self;
        receiver.windows[window].consume(slot, bytes);
        if let Some(refill) = refill {
            receiver.windows[window].keys.refill(refill);
        }
        if retire {
            drop(receiver.windows.remove(window));
        } else {
            receiver.remove(victims);
        }
        if let Some(window) = rekey {
            receiver.windows.push_back(window);
        }
        payload.append_to(output);
        Ok(effects)
    }
}

impl Receiver {
    /// Authenticate an original cached KID before replay/byte/window commit.
    /// Unknown or consumed IDs are explicit; forged tags leave the valid original
    /// KID available. Only exact used plaintext scratch is erased on every path.
    pub fn boxed(
        &mut self,
        identity: &Identity,
        packet: &[u8],
        scratch: &mut [u8],
    ) -> Result<Received, Error> {
        self.prepare_boxed(identity, packet, scratch)?.commit()
    }
    /// Authenticate and reserve every BOX receive effect without consuming its
    /// KID. An external endpoint/admission provider can refuse after authentication
    /// by dropping the exclusive guard, which erases the used plaintext scratch.
    ///
    /// # Errors
    /// Unknown KIDs, replay, bad authentication, invalid payloads and insufficient
    /// storage are refused without consuming a KID.
    pub fn prepare_boxed<'receiver, 'scratch>(
        &'receiver mut self,
        identity: &Identity,
        packet: &[u8],
        scratch: &'scratch mut [u8],
    ) -> Result<PreparedBox<'receiver, 'scratch>, Error> {
        self.check(identity)?;
        if packet.len() > MAX_PACKET_BYTES {
            return Err(Error::TooLarge);
        }
        let view = BoxView::parse(packet)?;
        let output = scratch
            .get_mut(..view.ciphertext.len())
            .ok_or(Error::Capacity)?;
        let mut matching = false;
        let mut unused = false;
        let mut selected = None;
        // A public selector is not an authenticator. Try each original unused
        // candidate before rejecting a collision; no candidate is consumed by a
        // bad tag, and a used earlier candidate cannot hide a live later one.
        'windows: for (window_index, window) in self.windows.iter().enumerate() {
            for slot in window.keys.candidates(view.kid) {
                matching = true;
                if slot.used {
                    continue;
                }
                unused = true;
                // The original master's cache has already matched the entire KID.
                let key = PayloadKey::derive(window.master.key(), slot.sequence)?;
                let payload = CipherPayload::separate(view.ciphertext, output)?;
                match key.open(payload, view.tag) {
                    Ok(_) => {
                        selected = Some((window_index, slot.position));
                        break 'windows;
                    }
                    Err(Error::Authentication) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        let Some((window, slot)) = selected else {
            return Err(if unused {
                Error::Authentication
            } else if matching {
                Error::Replay
            } else {
                Error::NotFound
            });
        };
        let n = output.len();
        let plaintext = Plaintext::new(output);
        let original = &self.windows[window];
        let bytes = original
            .bytes
            .checked_add(packet.len() as u64)
            .ok_or(Error::Overflow)?;
        let retire = bytes >= self.policy.maximum_secret_bytes;
        let body = Body::decode(plaintext.bytes())?;
        let message = Payload::message_range(&body, n);
        let incoming_ack = match body.control {
            Some(Control::Ack(ack)) => Some(ack),
            _ => None,
        };
        let RekeyPlan {
            window: rekey,
            ack: rekey_ack,
            ..
        } = self.rekey(identity, &body)?;
        // A retiring original window makes room for a new rekey and gets no credit.
        let (victims, refill) = if retire {
            ([None; 2], None)
        } else {
            let victims = self.victims(usize::from(rekey.is_some()), Some(window))?;
            let original = &mut self.windows[window];
            let refill = original
                .keys
                .prepare_refill_after_use(original.master.key())?;
            (victims, refill)
        };
        let cmac = &self.windows[window].cmac;
        let refill_ack = refill.as_ref().map(|plan| Ack {
            allowed: plan.granted(),
            cmac: *cmac,
        });
        let rekey_ack = rekey_ack.filter(|ack| !retire || ack.cmac != *cmac);
        let removed = victims.iter().flatten().count() + usize::from(retire);
        self.reserve_windows(usize::from(rekey.is_some()), removed)?;
        Ok(PreparedBox {
            receiver: self,
            window,
            slot,
            bytes,
            retire,
            victims,
            refill,
            rekey,
            payload: Payload { plaintext, message },
            effects: ReceiveEffects {
                incoming_ack,
                acknowledgements: [refill_ack, rekey_ack],
            },
        })
    }
}
