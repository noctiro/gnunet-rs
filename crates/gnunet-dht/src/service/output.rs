//! Original local recipients, with one body for all replies to the same block.

use super::{ClientId, Monitor, OutputBytes, Query, QueryId};
use alloc::{collections::VecDeque, vec::Vec};
use core::fmt;
use gnunet_types::Error;
use gnunet_wire::official::{
    FrameParts, OwnedFrame,
    dht::ipc::{self, RequestId},
};
mod block;
mod monitor;
mod queue;
pub use block::{BlockDelivery, BlockRecipients};
pub(super) use block::{BlockTarget, ResultRecipient};
pub use monitor::MonitorRecipients;
pub(super) use monitor::{MonitorPrefix, Observation, Observed};
pub(super) use queue::{Prepared, Queue, Stage};

/// One local output group with its original recipients and shared wire bytes.
pub struct Output<'id> {
    pub(super) destination: Destination<'id>,
    bytes: OutputBytes,
}

impl fmt::Debug for Output<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Output")
            .field("destination", &self.destination)
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

/// Only these original physical connections may receive the frame.
#[derive(Debug)]
pub enum Destination<'id> {
    /// A single original local connection.
    Client(Directed<'id>),
    /// The matching original monitor connections, in registration order.
    Monitors(MonitorRecipients<'id>),
    /// Query results and a possible monitor notice paired with one block.
    Block(BlockRecipients<'id>),
}

impl<'id> Destination<'id> {
    /// Retire this physical connection's unadmitted frames. Returns whether
    /// the output still has recipients.
    pub fn disconnect(&mut self, client: ClientId<'id>) -> bool {
        match self {
            Self::Client(directed) => directed.client != client,
            Self::Monitors(group) => {
                group.disconnect(client);
                !group.is_empty()
            }
            Self::Block(group) => {
                group.disconnect(client);
                !group.is_empty()
            }
        }
    }

    /// Remove only frames belonging to this connection's original request.
    /// Returns whether the output still has recipients.
    pub fn cancel_query(&mut self, client: ClientId<'id>, request: ipc::Stop<'_>) -> bool {
        match self {
            Self::Client(directed) => {
                directed.client != client
                    || directed
                        .query
                        .as_ref()
                        .is_none_or(|query| !query.matches(request))
            }
            Self::Monitors(_) => true,
            Self::Block(group) => {
                group.cancel_query(client, request);
                !group.is_empty()
            }
        }
    }

    pub(super) fn retain_monitors(&mut self, monitors: &[Monitor<'id>]) -> bool {
        match self {
            Self::Client(_) => true,
            Self::Monitors(group) => {
                group.retain_matching(monitors);
                !group.is_empty()
            }
            Self::Block(group) => {
                group.retain_monitors(monitors);
                !group.is_empty()
            }
        }
    }
}

/// A directed frame preserves the original connection and optional GET correlation.
#[derive(Debug)]
pub struct Directed<'id> {
    client: ClientId<'id>,
    query: Option<Correlation<'id>>,
}

#[derive(Debug)]
struct Correlation<'id> {
    token: QueryId<'id>,
    key: [u8; 64],
    id: RequestId,
}

impl<'id> Correlation<'id> {
    fn new(query: &Query<'id>) -> Self {
        Self {
            token: query.token,
            key: query.key,
            id: query.id,
        }
    }

    fn matches(&self, request: ipc::Stop<'_>) -> bool {
        &self.key == request.key && self.id == request.id
    }
}

impl<'id> Directed<'id> {
    pub(super) fn client_only(client: ClientId<'id>) -> Self {
        Self {
            client,
            query: None,
        }
    }

    pub(super) fn reply(query: &Query<'id>) -> Self {
        Self {
            client: query.client,
            query: Some(Correlation::new(query)),
        }
    }

    /// Original physical destination, which cannot be reconstructed from its serial.
    #[must_use]
    pub const fn client(&self) -> ClientId<'id> {
        self.client
    }

    /// Original local GET, when the frame is its result.
    #[must_use]
    pub fn query(&self) -> Option<QueryId<'id>> {
        self.query.as_ref().map(|query| query.token)
    }
}

impl<'id> Output<'id> {
    pub(super) fn directed(destination: Directed<'id>, bytes: Vec<u8>) -> Self {
        Self {
            destination: Destination::Client(destination),
            bytes: OutputBytes::owned(OwnedFrame::new(bytes)),
        }
    }

    pub(super) fn block(targets: VecDeque<BlockTarget<'id>>, payload: OutputBytes) -> Self {
        Self {
            destination: Destination::Block(BlockRecipients::new(targets)),
            bytes: payload,
        }
    }

    /// The original destinations, in admission order. Distinct queries may
    /// belong to the same physical connection.
    pub fn clients(&self) -> impl Iterator<Item = ClientId<'id>> + '_ {
        self.deliveries().map(Delivery::client)
    }

    /// The exact wire frame for each original recipient, without joining bytes.
    pub fn deliveries(&self) -> impl Iterator<Item = Delivery<'_, 'id>> + '_ {
        let (client, monitors, block) = match &self.destination {
            Destination::Client(client) => (Some(client.client), None, None),
            Destination::Monitors(group) => (None, Some(group), None),
            Destination::Block(group) => (None, None, Some(group)),
        };
        let complete = client
            .into_iter()
            .chain(monitors.into_iter().flat_map(MonitorRecipients::clients))
            .map(|client| Delivery {
                client,
                prefix: self.bytes.bytes(),
                payload: &[],
            });
        complete.chain(
            block
                .into_iter()
                .flat_map(|group| group.deliveries(self.bytes.bytes())),
        )
    }

    /// Complete bytes when the group stores a contiguous frame.
    #[must_use]
    pub fn contiguous(&self) -> Option<&[u8]> {
        (!matches!(self.destination, Destination::Block(_))).then_some(self.bytes.bytes())
    }

    /// Transfer the original allocation and destinations to the local transport.
    /// For [`Destination::Block`], the allocation contains only the shared
    /// payload; the prefixes belong to its recipients. Other destinations
    /// use the allocation as a complete frame.
    #[must_use]
    pub fn into_parts(self) -> (Destination<'id>, OutputBytes) {
        (self.destination, self.bytes)
    }

    pub(super) fn charge(&self) -> Credit {
        match &self.destination {
            Destination::Client(_) => Credit {
                frames: 1,
                bytes: self.bytes.len(),
            },
            Destination::Monitors(group) => Credit {
                frames: group.len(),
                bytes: group.len() * self.bytes.len(),
            },
            Destination::Block(group) => group.charge(self.bytes.len()),
        }
    }
}

/// A borrow of one complete logical reply and its physical recipient.
#[derive(Clone, Copy)]
pub struct Delivery<'data, 'id> {
    client: ClientId<'id>,
    prefix: &'data [u8],
    payload: &'data [u8],
}

impl fmt::Debug for Delivery<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Delivery")
            .field("client", &self.client)
            .field("len", &(self.prefix.len() + self.payload.len()))
            .finish()
    }
}

impl<'data, 'id> Delivery<'data, 'id> {
    /// Original physical connection for these bytes.
    #[must_use]
    pub const fn client(self) -> ClientId<'id> {
        self.client
    }

    /// View the validated wire prefix and optional separate payload.
    ///
    /// # Errors
    /// Reports a mismatch between the encoded header and combined wire length.
    pub fn wire(self) -> Result<FrameParts<'data>, Error> {
        FrameParts::new(self.prefix, self.payload)
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Credit {
    pub frames: usize,
    pub bytes: usize,
}

impl Credit {
    pub(super) fn check(self, count: usize, size: usize) -> Result<(), Error> {
        let bytes = count.checked_mul(size).ok_or(Error::Overflow)?;
        if count > self.frames || bytes > self.bytes {
            return Err(Error::Capacity);
        }
        Ok(())
    }

    pub(super) fn take(&mut self, size: usize) -> Result<(), Error> {
        self.check(1, size)?;
        self.frames -= 1;
        self.bytes -= size;
        Ok(())
    }
}
