//! Durable initial receive admission after handshake authentication.
use super::{
    MAX_PACKET_BYTES, Payload, ReceiveEffects, ReceiveLayout, Received, Receiver, RekeyPlan,
    ReplayStore, SelectorChanges, Window,
};
use crate::{
    Identity, handshake,
    wire::{self, Body, Control},
};
use alloc::vec::Vec;
use gnunet_types::Error;

/// An authenticated initial exchange with all receiver storage reserved.
/// Dropping the guard erases the used scratch and new keys without changing
/// existing windows or the durable replay namespace.
#[must_use = "Commit after external admission succeeds, or drop to refuse without persisting replay state"]
pub struct PreparedInitial<'receiver, 'scratch> {
    receiver: &'receiver mut Receiver,
    monotonic: u64,
    victims: [Option<usize>; 2],
    window: Window,
    rekey: Option<Window>,
    payload: Payload<'scratch>,
    effects: ReceiveEffects,
}

impl core::fmt::Debug for PreparedInitial<'_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedInitial").finish_non_exhaustive()
    }
}

impl PreparedInitial<'_, '_> {
    /// Dimensions of the message and ACK effects to be published.
    #[must_use]
    pub fn layout(&self) -> ReceiveLayout {
        self.effects.layout(&self.payload)
    }

    /// Exact selector membership changes if this exchange commits.
    #[must_use]
    pub fn selector_changes(&self) -> SelectorChanges<'_> {
        let [first, second] = self.receiver.victim_keys(self.victims);
        SelectorChanges {
            removed: [first, second, &[]],
            added: [
                self.window.keys.records(),
                self.rekey
                    .as_ref()
                    .map_or(&[], |window| window.keys.records()),
            ],
        }
    }

    /// Commit the exchange and return an independently owned message.
    ///
    /// # Errors
    /// A message allocation or replay store refusal leaves the windows unchanged.
    pub fn commit(self, replay: &mut impl ReplayStore) -> Result<Received, Error> {
        Received::capture(self.layout().message_bytes(), |output| {
            self.commit_into(replay, output)
        })
    }

    /// Persist replay before appending the application message to reserved output.
    /// The caller owns the appended bytes. The used scratch is erased on return.
    ///
    /// # Errors
    /// Insufficient spare output capacity refuses before calling the replay store.
    /// A replay store refusal leaves the output and receive windows unchanged.
    pub fn commit_into(
        self,
        replay: &mut impl ReplayStore,
        output: &mut Vec<u8>,
    ) -> Result<ReceiveEffects, Error> {
        self.payload
            .check_capacity(output.capacity() - output.len())?;
        let Self {
            receiver,
            monotonic,
            victims,
            window,
            rekey,
            payload,
            effects,
        } = self;
        replay.commit(receiver.local, receiver.peer, monotonic)?;
        receiver.remove(victims);
        receiver.windows.push_back(window);
        if let Some(window) = rekey {
            receiver.windows.push_back(window);
        }
        payload.append_to(output);
        Ok(effects)
    }
}

impl Receiver {
    /// Authenticate a genuine KX, preflight every retained effect/key, then commit
    /// durable replay exactly once before activation or application release.
    /// Rejected storage/unknown outcomes publish no new ACK/payload/key window.
    pub fn initial(
        &mut self,
        identity: &Identity,
        packet: &[u8],
        scratch: &mut [u8],
        replay: &mut impl ReplayStore,
    ) -> Result<Received, Error> {
        self.prepare_initial(identity, packet, scratch)?
            .commit(replay)
    }

    /// Authenticate a wire exchange and prepare its effects without committing replay.
    ///
    /// # Errors
    /// Invalid, replayed or unauthenticated packets and unavailable receiver
    /// storage are refused without changing which keys or timestamps are accepted.
    pub fn prepare_initial<'receiver, 'scratch>(
        &'receiver mut self,
        identity: &Identity,
        packet: &[u8],
        scratch: &'scratch mut [u8],
    ) -> Result<PreparedInitial<'receiver, 'scratch>, Error> {
        self.check(identity)?;
        if packet.len() > MAX_PACKET_BYTES {
            return Err(Error::TooLarge);
        }
        let opened = handshake::open(identity, packet, scratch)?;
        self.plan_initial(identity, opened)
    }

    /// Commit an initial packet already authenticated by a dispatcher.
    pub fn initial_opened(
        &mut self,
        identity: &Identity,
        opened: handshake::Opened<'_>,
        replay: &mut impl ReplayStore,
    ) -> Result<Received, Error> {
        self.prepare_initial_opened(identity, opened)?
            .commit(replay)
    }

    /// Preflight the original already authenticated exchange for this receiver.
    /// The dispatcher can reserve its external effects before the one durable
    /// replay commit. The guard retains and erases the used plaintext scratch.
    ///
    /// # Errors
    /// The verified exchange must match this receiver. Stale, replayed and
    /// oversized exchanges or unavailable receiver storage are refused.
    pub fn prepare_initial_opened<'receiver, 'scratch>(
        &'receiver mut self,
        identity: &Identity,
        opened: handshake::Opened<'scratch>,
    ) -> Result<PreparedInitial<'receiver, 'scratch>, Error> {
        self.check(identity)?;
        if opened.packet_bytes() > MAX_PACKET_BYTES {
            return Err(Error::TooLarge);
        }
        self.plan_initial(identity, opened)
    }

    fn plan_initial<'receiver, 'scratch>(
        &'receiver mut self,
        identity: &Identity,
        opened: handshake::Opened<'scratch>,
    ) -> Result<PreparedInitial<'receiver, 'scratch>, Error> {
        if opened.receiver() != self.local || opened.sender() != self.peer {
            return Err(Error::Authentication);
        }
        let cmac = *opened.cmac().ok_or(Error::Stale)?;
        if self.contains(&cmac).is_some() {
            return Err(Error::Replay);
        }
        let body = Body::decode(opened.body())?;
        let message = Payload::message_range(&body, wire::CONFIRMATION + opened.body().len());
        let incoming_ack = match body.control {
            Some(Control::Ack(ack)) => Some(ack),
            _ => None,
        };
        let RekeyPlan {
            window: rekey,
            ack: rekey_ack,
            protect: rekey_protected,
        } = self.rekey(identity, &body)?;
        if rekey.as_ref().is_some_and(|r| r.cmac == cmac) {
            return Err(Error::Replay);
        }
        let monotonic = opened.monotonic();
        let (secret, plaintext) = opened.into_parts()?;
        let window = Window::new(secret.into_master(), cmac)?;
        let ack = window.ack();
        let added = 1 + usize::from(rekey.is_some());
        let victims = self.victims(added, rekey_protected)?;
        self.reserve_windows(added, victims.iter().flatten().count())?;
        Ok(PreparedInitial {
            receiver: self,
            monotonic,
            victims,
            window,
            rekey,
            payload: Payload { plaintext, message },
            effects: ReceiveEffects {
                incoming_ack,
                acknowledgements: [Some(ack), rekey_ack],
            },
        })
    }
}
