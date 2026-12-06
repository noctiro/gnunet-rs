//! Verify an original peer frame's route and append the actual sender.

use super::NetworkOwner;
use crate::path::{ReceiveContext, RecordedPath, TrackedPath, receive_incoming};
use alloc::vec::Vec;
use gnunet_hash::hash512;
use gnunet_types::{AbsoluteTime, Error};
use gnunet_wire::official::dht::{PATH_ELEMENT_LEN, Path, PutMessage, ResultMessage, RouteOptions};

#[derive(Clone, Copy)]
enum Segment {
    Put,
    Get,
}

/// These fields come from one decoded input. Its kind determines which path
/// segment can be extended.
pub(super) struct RouteInput<'a> {
    payload: &'a [u8],
    expiration: AbsoluteTime,
    options: RouteOptions,
    recorded: RecordedPath<'a>,
    signature: Option<&'a [u8; 64]>,
    append: Segment,
}

impl<'a> From<PutMessage<'a>> for RouteInput<'a> {
    fn from(put: PutMessage<'a>) -> Self {
        Self {
            payload: put.payload,
            expiration: put.expiration,
            options: put.options,
            recorded: RecordedPath {
                truncated: put.truncated_peer,
                put: put.put_path,
                get: Path::empty(),
            },
            signature: put.sender_signature,
            append: Segment::Put,
        }
    }
}

impl<'a> From<ResultMessage<'a>> for RouteInput<'a> {
    fn from(result: ResultMessage<'a>) -> Self {
        Self {
            payload: result.payload,
            expiration: result.expiration,
            options: result.options,
            recorded: RecordedPath {
                truncated: result.truncated_peer,
                put: result.put_path,
                get: result.get_path,
            },
            signature: result.sender_signature,
            append: Segment::Get,
        }
    }
}

pub(super) struct IncomingBlock<'a> {
    payload: &'a [u8],
    options: RouteOptions,
    route: Option<Recorded<'a>>,
}

struct Recorded<'a> {
    digest: [u8; 64],
    truncated: Option<[u8; 32]>,
    segments: Segments<'a>,
}

enum Segments<'a> {
    Put(Vec<u8>),
    Result { put: Path<'a>, get: Vec<u8> },
}

impl<'a> IncomingBlock<'a> {
    pub(super) const fn payload(&self) -> &'a [u8] {
        self.payload
    }

    pub(super) const fn options(&self) -> RouteOptions {
        self.options
    }

    pub(super) fn paths(&self) -> Result<(Path<'_>, Path<'_>), Error> {
        match self.route.as_ref().map(|route| &route.segments) {
            None => Ok((Path::empty(), Path::empty())),
            Some(Segments::Put(put)) => Ok((Path::new(put)?, Path::empty())),
            Some(Segments::Result { put, get }) => Ok((*put, Path::new(get)?)),
        }
    }

    pub(super) fn truncated(&self) -> Option<&[u8; 32]> {
        self.route
            .as_ref()
            .and_then(|route| route.truncated.as_ref())
    }

    pub(super) fn recorded_digest(&self) -> Option<&[u8; 64]> {
        self.route.as_ref().map(|route| &route.digest)
    }

    pub(super) fn payload_hash(&self) -> [u8; 64] {
        self.recorded_digest()
            .copied()
            .unwrap_or_else(|| hash512(self.payload))
    }
}

impl NetworkOwner<'_> {
    pub(super) fn receive_block<'a>(
        &self,
        input: RouteInput<'a>,
        sender: &[u8; 32],
        now: u64,
    ) -> Result<IncomingBlock<'a>, Error> {
        let RouteInput {
            payload,
            expiration,
            mut options,
            recorded,
            signature,
            append,
        } = input;
        if !options.contains(RouteOptions::RECORD_ROUTE) {
            if recorded.truncated.is_some() || !recorded.is_empty() || signature.is_some() {
                return Err(Error::Authentication);
            }
            return Ok(IncomingBlock {
                payload,
                options,
                route: None,
            });
        }
        let signature = signature.ok_or(Error::Authentication)?;
        if recorded.len().checked_add(1).ok_or(Error::Overflow)? > self.limits.path_entries {
            return Err(Error::Capacity);
        }
        let path = receive_incoming(
            &TrackedPath {
                payload,
                expiration,
                recorded,
                sender_signature: signature,
            },
            ReceiveContext {
                sender,
                recipient: self.peers.local().public(),
                now: AbsoluteTime::from_micros(now),
            },
        )?;
        if path.removed != 0 {
            options = options | RouteOptions::TRUNCATED;
        }
        let extended = match append {
            Segment::Put => path.put,
            Segment::Get => path.get,
        };
        let size = extended
            .as_bytes()
            .len()
            .checked_add(PATH_ELEMENT_LEN)
            .ok_or(Error::Overflow)?;
        let mut bytes = crate::service::reserved(size)?;
        bytes.extend_from_slice(extended.as_bytes());
        bytes.extend_from_slice(signature);
        bytes.extend_from_slice(sender);
        let segments = match append {
            Segment::Put => Segments::Put(bytes),
            Segment::Get => Segments::Result {
                put: path.put,
                get: bytes,
            },
        };
        Ok(IncomingBlock {
            payload,
            options,
            route: Some(Recorded {
                digest: *path.payload_hash(),
                truncated: path.truncated,
                segments,
            }),
        })
    }
}
