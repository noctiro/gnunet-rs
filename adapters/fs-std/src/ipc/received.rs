//! Storage for a checked FS reply. Only borrowed payloads and registration
//! receipts retain wire bytes once the original reader advances.

use gnunet_fs::{
    Location,
    client::{Client, Epoch, Event},
};
use gnunet_types::{AbsoluteTime, Error};
use gnunet_wire::official::{
    FrameInput, HEADER_LEN, OwnedFrame,
    fs::{BlockType, CLIENT_PUT_PREFIX, ClientPut, INDEX_LIST_ENTRY_PREFIX},
};

enum Reply {
    Block {
        frame: OwnedFrame,
        block_type: BlockType,
        expiration: AbsoluteTime,
        last_transmission: AbsoluteTime,
        num_transmissions: u32,
        respect_offered: u32,
    },
    Location(Location),
    Registration(Registration),
    IndexEntry {
        frame: OwnedFrame,
        file_id: [u8; 64],
        length: usize,
    },
    IndexEnd,
    Unindexed,
}

enum Registration {
    // The wire codec requires a header-only reply, but the WAL keeps the original
    // bytes as evidence. Storing the header inline needs no frame allocation.
    Started([u8; HEADER_LEN]),
    Failed { frame: OwnedFrame, length: usize },
}

/// One accepted service event, retaining bytes only while the event needs them.
/// A D/I event authenticates the encrypted block's query, not a whole file tree.
pub struct Received(Reply);

impl Received {
    pub(super) fn prepare<'id, const KNOWN: usize>(
        mut input: FrameInput<'_>,
        client: &mut Client<'id, '_, KNOWN>,
        epoch: Epoch<'id>,
        now: AbsoluteTime,
    ) -> Result<Option<Self>, Error> {
        let capacity = input.bytes().len();
        let (event, acceptance) = client.prepare_receive(epoch, now, input.bytes())?;
        let reply = match event {
            Event::Ignored => return Ok(None),
            Event::Block(result) => {
                let ClientPut {
                    block_type,
                    expiration,
                    last_transmission,
                    num_transmissions,
                    respect_offered,
                    ..
                } = result;
                Reply::Block {
                    frame: input.try_retain(capacity)?,
                    block_type,
                    expiration,
                    last_transmission,
                    num_transmissions,
                    respect_offered,
                }
            }
            Event::Location(location) => Reply::Location(location),
            Event::IndexStarted => Reply::Registration(Registration::Started(
                input.bytes().try_into().map_err(|_| Error::Malformed)?,
            )),
            Event::IndexFailed(message) => {
                let length = message.len();
                Reply::Registration(Registration::Failed {
                    frame: input.try_retain(capacity)?,
                    length,
                })
            }
            Event::IndexEntry { file_id, filename } => {
                let length = filename.len();
                Reply::IndexEntry {
                    frame: input.try_retain(capacity)?,
                    file_id,
                    length,
                }
            }
            Event::IndexEnd => Reply::IndexEnd,
            Event::Unindexed => Reply::Unindexed,
        };
        acceptance.commit();
        Ok(Some(Self(reply)))
    }

    pub(super) fn is_block(&self) -> bool {
        matches!(self.0, Reply::Block { .. })
    }

    /// Exact wire bytes of an INDEX_START reply, for a registration receipt.
    #[must_use]
    pub fn index_start_response_bytes(&self) -> Option<&[u8]> {
        match &self.0 {
            Reply::Registration(Registration::Started(header)) => Some(header),
            Reply::Registration(Registration::Failed { frame, .. }) => Some(frame.bytes()),
            _ => None,
        }
    }

    /// Borrow the accepted event without copying its block or raw path bytes.
    #[must_use]
    pub fn event(&self) -> Event<'_> {
        match &self.0 {
            Reply::Block {
                frame,
                block_type,
                expiration,
                last_transmission,
                num_transmissions,
                respect_offered,
            } => Event::Block(ClientPut {
                block_type: *block_type,
                expiration: *expiration,
                last_transmission: *last_transmission,
                num_transmissions: *num_transmissions,
                respect_offered: *respect_offered,
                block: &frame.bytes()[CLIENT_PUT_PREFIX..],
            }),
            Reply::Location(location) => Event::Location(*location),
            Reply::Registration(Registration::Started(_)) => Event::IndexStarted,
            Reply::Registration(Registration::Failed { frame, length }) => {
                Event::IndexFailed(&frame.bytes()[HEADER_LEN..][..*length])
            }
            Reply::IndexEntry {
                frame,
                file_id,
                length,
            } => Event::IndexEntry {
                file_id: *file_id,
                filename: &frame.bytes()[INDEX_LIST_ENTRY_PREFIX..][..*length],
            },
            Reply::IndexEnd => Event::IndexEnd,
            Reply::Unindexed => Event::Unindexed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_fs::client::{Instance, Limits};
    use gnunet_wire::official::fs::{Request, Response};

    fn receive(request: Request<'_>, response: &[u8]) -> Result<Received, Error> {
        let now = AbsoluteTime::from_micros(1);
        let mut instance = Instance::new();
        let mut client = Client::<0>::new(
            &mut instance,
            request,
            Limits::default(),
            now,
            AbsoluteTime::from_micros(2),
        )?;
        let epoch = client.begin_connection(now)?;
        let mut bytes = [0; 128];
        let prepared = client.prepare(epoch, now, &mut bytes)?;
        client.written(&prepared, now)?;
        let result = Received::prepare(response.into(), &mut client, epoch, now)?;
        assert!(client.completed());
        result.ok_or(Error::NotReady)
    }

    #[test]
    fn management_replies_keep_only_registration_evidence() -> Result<(), Error> {
        let start = Request::IndexStart {
            device: 0,
            inode: 0,
            file_id: [1; 64],
            filename: b"a",
        };
        let mut bytes = [0; 32];
        let length = Response::IndexStarted.encode(&mut bytes)?;
        let ack = receive(start, &bytes[..length])?;
        assert!(matches!(ack.event(), Event::IndexStarted));
        assert_eq!(ack.index_start_response_bytes(), Some(&bytes[..length]));

        let message: &[u8] = &[0xff, b'!'];
        let length = Response::IndexFailed { message }.encode(&mut bytes)?;
        let refused = receive(start, &bytes[..length])?;
        assert!(matches!(refused.event(), Event::IndexFailed(raw) if raw == message));
        assert_eq!(refused.index_start_response_bytes(), Some(&bytes[..length]));

        let length = Response::IndexEnd.encode(&mut bytes)?;
        let end = receive(Request::IndexList, &bytes[..length])?;
        assert!(matches!(end.event(), Event::IndexEnd));
        assert_eq!(end.index_start_response_bytes(), None);

        let length = Response::Unindexed.encode(&mut bytes)?;
        let unindexed = receive(Request::Unindex { file_id: [1; 64] }, &bytes[..length])?;
        assert!(matches!(unindexed.event(), Event::Unindexed));
        assert_eq!(unindexed.index_start_response_bytes(), None);
        Ok(())
    }
}
