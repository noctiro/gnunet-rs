//! Checked native requests carried across the serialized worker boundary.

use gnunet_datastore::ReplyKind;
use gnunet_service_runtime::framing::{
    Class, Framed, OwnedFrame, ReceiveLayout, ReceiveStorage, SendQueue,
};
use gnunet_types::Error;
use gnunet_wire::official::{
    AbsoluteTime, FrameBuffer, FrameInput, HEADER_LEN,
    datastore::{DATA_LEN, Data, Request, STATUS_LEN},
    message_type::{DATASTORE_PUT, DATASTORE_REMOVE},
};

pub(super) const STORAGE: ReceiveStorage = ReceiveStorage::TransferSelected(&[
    ReceiveLayout::exact(DATASTORE_PUT),
    ReceiveLayout::exact(DATASTORE_REMOVE),
]);

type Key = [u8; 64];

struct PutFields {
    reservation: u32,
    kind: u32,
    priority: u32,
    anonymity: u32,
    replication: u32,
    uid: u64,
    expiration: AbsoluteTime,
    key: Key,
}

impl PutFields {
    fn from_data(data: Data<'_>) -> Self {
        Self {
            reservation: data.reservation,
            kind: data.kind,
            priority: data.priority,
            anonymity: data.anonymity,
            replication: data.replication,
            uid: data.uid,
            expiration: data.expiration,
            key: *data.key,
        }
    }

    fn with_value<'a>(&'a self, value: &'a [u8]) -> Data<'a> {
        Data {
            reservation: self.reservation,
            kind: self.kind,
            priority: self.priority,
            anonymity: self.anonymity,
            replication: self.replication,
            uid: self.uid,
            expiration: self.expiration,
            key: &self.key,
            value,
        }
    }
}

enum Operation {
    Reserve {
        amount: u64,
        entries: u32,
    },
    Release(u32),
    Put {
        fields: PutFields,
        value: OwnedFrame,
    },
    Get {
        key: Option<Key>,
        kind: u32,
        next_uid: u64,
        random: bool,
    },
    Replication,
    ZeroAnonymity {
        kind: u32,
        next_uid: u64,
    },
    Remove {
        key: Key,
        value: OwnedFrame,
    },
    Drop,
}

pub(super) struct CheckedRequest {
    reply: ReplyKind,
    operation: Operation,
}

impl CheckedRequest {
    pub(super) fn into_value(self) -> Option<OwnedFrame> {
        match self.operation {
            Operation::Put { value, .. } | Operation::Remove { value, .. } => Some(value),
            _ => None,
        }
    }

    pub(super) fn reply(&self) -> ReplyKind {
        self.reply
    }

    pub(super) fn borrow(&self) -> Request<'_> {
        match self.operation {
            Operation::Reserve { amount, entries } => Request::Reserve { amount, entries },
            Operation::Release(reservation) => Request::Release { reservation },
            Operation::Put {
                ref fields,
                ref value,
            } => Request::Put(fields.with_value(value.bytes())),
            Operation::Get {
                ref key,
                kind,
                next_uid,
                random,
            } => Request::Get {
                key: key.as_ref(),
                kind,
                next_uid,
                random,
            },
            Operation::Replication => Request::Replication,
            Operation::ZeroAnonymity { kind, next_uid } => {
                Request::ZeroAnonymity { kind, next_uid }
            }
            Operation::Remove { ref key, ref value } => Request::Remove {
                key,
                value: value.bytes(),
            },
            Operation::Drop => Request::Drop,
        }
    }
}

/// A malformed complete frame stays in command order without its storage.
pub(super) type ReceivedRequest = Result<CheckedRequest, Error>;

pub(super) fn receive(framed: &mut Framed<u64>) -> Result<ReceivedRequest, Error> {
    let received = framed
        .with_frame_input_and_send_queue(|input, queue| {
            prepare(input, |reply| reserve_reply(queue, reply))
        })
        .ok_or(Error::NotReady)??;
    framed.release_frame();
    Ok(received)
}

fn reserve_reply(mut queue: SendQueue<'_, u64>, reply: ReplyKind) -> Result<(), Error> {
    // One backend operation and its reply can be outstanding on this socket.
    match reply {
        ReplyKind::None => Ok(()),
        ReplyKind::Status => {
            queue.reserve(reply.buffer_bytes(), Class::Ordinary)?;
            queue.reserve_short(STATUS_LEN, Class::Ordinary)
        }
        ReplyKind::Query => queue.reserve_short(HEADER_LEN, Class::Ordinary),
    }
}

// Decode and preflight while the connection still owns the input. An invalid
// complete frame becomes an ordered worker error; a local resource failure
// leaves the input in place for the reactor to close the connection.
pub(super) fn prepare(
    input: FrameInput<'_>,
    reserve: impl FnOnce(ReplyKind) -> Result<(), Error>,
) -> Result<ReceivedRequest, Error> {
    let request = match Request::decode(input.bytes()) {
        Ok(request) => request,
        Err(error) => return Ok(Err(error)),
    };
    let reply = ReplyKind::for_request(request);
    reserve(reply)?;

    let operation = match request {
        Request::Reserve { amount, entries } => Operation::Reserve { amount, entries },
        Request::Release { reservation } => Operation::Release(reservation),
        Request::Put(data) => Operation::Put {
            fields: PutFields::from_data(data),
            value: retain_value(input)?,
        },
        Request::Get {
            key,
            kind,
            next_uid,
            random,
        } => Operation::Get {
            key: key.copied(),
            kind,
            next_uid,
            random,
        },
        Request::Replication => Operation::Replication,
        Request::ZeroAnonymity { kind, next_uid } => Operation::ZeroAnonymity { kind, next_uid },
        Request::Remove { key, .. } => Operation::Remove {
            key: *key,
            value: retain_value(input)?,
        },
        Request::Drop => Operation::Drop,
    };
    Ok(Ok(CheckedRequest { reply, operation }))
}

fn retain_value(mut input: FrameInput<'_>) -> Result<OwnedFrame, Error> {
    let capacity = input.bytes().len();
    if capacity == DATA_LEN {
        return Ok(FrameBuffer::default().freeze());
    }
    input.skip_prefix(DATA_LEN)?;
    input.try_retain(capacity)
}

#[cfg(test)]
mod tests;
