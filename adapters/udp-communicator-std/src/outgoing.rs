use crate::{
    replay::{Journal, JournalError},
    socket::{DatagramSocket, PeerTarget},
};
use gnunet_resources::PackedSlot;
use gnunet_types::{Entropy, Error};
use gnunet_udp_communicator_core::{
    Identity,
    send::{Datagram, Mode, Sender},
};

pub(crate) struct Outgoing<'a> {
    pub(crate) socket: &'a mut DatagramSocket,
    pub(crate) target: PeerTarget,
    pub(crate) sender: &'a mut Sender,
    pub(crate) initial_queue: u32,
    pub(crate) queue: u32,
    pub(crate) message: &'a [u8],
}

pub(crate) struct Queued {
    pub(crate) operation: u64,
    pub(crate) mode: Mode,
}

pub(crate) fn admitted<Value>(result: Result<Value, Error>) -> Result<Option<Value>, Error> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(
            Error::TooLarge | Error::NotReady | Error::Capacity | Error::Entropy | Error::Timeout,
        ) => Ok(None),
        Err(error) => Err(error),
    }
}

impl Outgoing<'_> {
    pub(crate) fn enqueue<Failure: From<Error> + From<JournalError>>(
        self,
        completion: Option<PackedSlot>,
        identity: &Identity,
        journal: &mut Journal,
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Option<Queued>, Failure> {
        let mut buffer = self.socket.take_send_buffer()?;
        let mut submit = |result: Result<Datagram, Error>| -> Result<Option<Queued>, Failure> {
            let Some(packet) = admitted(result)? else {
                return Ok(None);
            };
            let queued = Queued {
                operation: packet.operation(),
                mode: packet.mode(),
            };
            Ok(self
                .socket
                .queue_peer(self.target, packet, completion)
                .ok()
                .map(|()| queued))
        };
        if self.queue != self.initial_queue {
            match self
                .sender
                .boxed_reusing(identity, self.message, now, entropy, &mut buffer)
            {
                Err(Error::NotReady) if self.message.len() <= self.sender.initial_mtu() => {}
                result => return submit(result),
            }
        }
        let (stamp, _) = journal.reserve_monotime(1, 1)?;
        submit(self.sender.initial_reusing(
            identity,
            self.message,
            stamp,
            now,
            entropy,
            &mut buffer,
        ))
    }
}
