//! Ordered query and monitor deliveries using one original block payload.

use super::{Correlation, Credit, Delivery, MonitorPrefix};
use crate::service::{ClientId, Monitor, OutputBytes, Query};
use alloc::{collections::VecDeque, vec::Vec};
use core::fmt;
use gnunet_types::{Error, Rejected};
#[cfg(feature = "shared-frame")]
use gnunet_wire::official::SharedFrame;
use gnunet_wire::official::{OwnedFrame, dht::ipc};

#[derive(Debug)]
pub(in crate::service) enum BlockTarget<'id> {
    Result(ResultRecipient<'id>),
    Monitors(MonitorPrefix<'id>),
}

pub(in crate::service) struct ResultRecipient<'id> {
    client: ClientId<'id>,
    correlation: Correlation<'id>,
    prefix: OutputBytes,
}

impl<'id> ResultRecipient<'id> {
    pub(in crate::service) fn new(query: &Query<'id>, prefix: Vec<u8>) -> Self {
        Self {
            client: query.client,
            correlation: Correlation::new(query),
            prefix: OutputBytes::owned(OwnedFrame::new(prefix)),
        }
    }
}

impl fmt::Debug for ResultRecipient<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResultRecipient")
            .field("client", &self.client)
            .field("query", &self.correlation.token)
            .field("prefix_len", &self.prefix.len())
            .finish()
    }
}

/// The next original connection and its official prefix for a shared block.
pub enum BlockDelivery<'data, 'id> {
    /// A query result prefix, specific to its original request.
    Result {
        /// The original physical connection.
        client: ClientId<'id>,
        /// Official frame bytes preceding the shared block.
        prefix: &'data [u8],
    },
    /// One monitor notice prefix, common to a run of matching connections.
    Monitor {
        /// The next original physical connection.
        client: ClientId<'id>,
        /// Official frame bytes preceding the shared block.
        prefix: &'data [u8],
        /// Remaining connections for this same notice, including this one.
        recipients: usize,
    },
}

impl fmt::Debug for BlockDelivery<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::Result { .. } => "Query",
            Self::Monitor { .. } => "Monitor",
        };
        f.debug_struct("BlockDelivery")
            .field("kind", &kind)
            .field("client", &self.client())
            .field("prefix_len", &self.prefix().len())
            .finish()
    }
}

impl<'data, 'id> BlockDelivery<'data, 'id> {
    /// Original physical connection for this frame.
    #[must_use]
    pub const fn client(&self) -> ClientId<'id> {
        match self {
            Self::Result { client, .. } | Self::Monitor { client, .. } => *client,
        }
    }

    /// Wire metadata and header to send ahead of the block.
    #[must_use]
    pub const fn prefix(&self) -> &'data [u8] {
        match self {
            Self::Result { prefix, .. } | Self::Monitor { prefix, .. } => prefix,
        }
    }
}

/// Original recipients of one block, with query replies before their monitor notice.
#[derive(Debug)]
pub struct BlockRecipients<'id> {
    targets: VecDeque<BlockTarget<'id>>,
}

impl<'id> BlockRecipients<'id> {
    pub(super) fn new(targets: VecDeque<BlockTarget<'id>>) -> Self {
        Self { targets }
    }

    /// Next original recipient to admit or retire.
    #[must_use]
    pub fn front(&self) -> Option<BlockDelivery<'_, 'id>> {
        match self.targets.front()? {
            BlockTarget::Result(reply) => Some(BlockDelivery::Result {
                client: reply.client,
                prefix: reply.prefix.bytes(),
            }),
            BlockTarget::Monitors(m) => Some(BlockDelivery::Monitor {
                client: m.recipients.front()?,
                prefix: m.prefix.bytes(),
                recipients: m.recipients.len(),
            }),
        }
    }

    /// Transfer the front query's prefix or the final monitor's exclusive prefix.
    /// The admission sees the remaining recipients, so it can also transfer the
    /// payload when none remain. A refusal restores the original target unchanged.
    /// Returns `None` when the front prefix is shared, has multiple recipients,
    /// or no recipient remains.
    pub fn try_admit_prefix(
        &mut self,
        admit: impl FnOnce(OwnedFrame, &Self) -> Result<(), Rejected<OwnedFrame>>,
    ) -> Option<Result<(), Error>> {
        let last_target = self.targets.len() == 1;
        let mut target = self.targets.pop_front_if(|target| match target {
            BlockTarget::Result(_) => true,
            BlockTarget::Monitors(m) => last_target && m.recipients.len() == 1,
        })?;
        let prefix = match &mut target {
            BlockTarget::Result(reply) => &mut reply.prefix,
            BlockTarget::Monitors(m) => &mut m.prefix,
        };
        let Some(owned) = prefix.take_owned() else {
            self.targets.push_front(target);
            return None;
        };
        Some(match admit(owned, self) {
            Ok(()) => Ok(()),
            Err(Rejected { reason, value }) => {
                *prefix = OutputBytes::owned(value);
                self.targets.push_front(target);
                Err(reason)
            }
        })
    }

    /// Share the original front monitor prefix without advancing its recipients.
    /// A retry shares the same allocation. A front query is not a monitor notice.
    #[cfg(feature = "shared-frame")]
    pub fn try_share_monitor_prefix(&mut self) -> Result<&SharedFrame, Error> {
        match self.targets.front_mut() {
            Some(BlockTarget::Monitors(monitor)) => monitor.prefix.try_share_frame(),
            _ => Err(Error::Conflict),
        }
    }

    /// Advance one original recipient after admission or retirement.
    pub fn advance(&mut self) {
        if let Some(BlockTarget::Monitors(m)) = self.targets.front_mut() {
            m.recipients.pop_front();
            if !m.recipients.is_empty() {
                return;
            }
        }
        self.targets.pop_front();
    }

    /// Whether no original recipients remain for this block.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    pub(super) fn disconnect(&mut self, client: ClientId<'id>) {
        self.targets.retain_mut(|target| match target {
            BlockTarget::Result(reply) => reply.client != client,
            BlockTarget::Monitors(m) => {
                m.recipients.disconnect(client);
                !m.recipients.is_empty()
            }
        });
    }

    pub(super) fn cancel_query(&mut self, client: ClientId<'id>, request: ipc::Stop<'_>) {
        self.targets.retain(|target| match target {
            BlockTarget::Result(reply) => {
                reply.client != client || !reply.correlation.matches(request)
            }
            BlockTarget::Monitors(_) => true,
        });
    }

    pub(super) fn retain_monitors(&mut self, monitors: &[Monitor<'id>]) {
        self.targets.retain_mut(|target| match target {
            BlockTarget::Result(_) => true,
            BlockTarget::Monitors(m) => {
                m.recipients.retain_matching(monitors);
                !m.recipients.is_empty()
            }
        });
    }

    pub(super) fn deliveries<'data>(
        &'data self,
        payload: &'data [u8],
    ) -> impl Iterator<Item = Delivery<'data, 'id>> + 'data {
        self.targets.iter().flat_map(move |target| {
            let (query, monitor) = match target {
                BlockTarget::Result(reply) => (
                    Some(Delivery {
                        client: reply.client,
                        prefix: reply.prefix.bytes(),
                        payload,
                    }),
                    None,
                ),
                BlockTarget::Monitors(m) => (None, Some(m)),
            };
            query
                .into_iter()
                .chain(monitor.into_iter().flat_map(move |m| {
                    m.recipients.clients().map(move |client| Delivery {
                        client,
                        prefix: m.prefix.bytes(),
                        payload,
                    })
                }))
        })
    }

    pub(super) fn charge(&self, payload_len: usize) -> Credit {
        let mut charge = Credit {
            frames: 0,
            bytes: 0,
        };
        for target in &self.targets {
            let (frames, prefix_len) = match target {
                BlockTarget::Result(reply) => (1, reply.prefix.len()),
                BlockTarget::Monitors(m) => (m.recipients.len(), m.prefix.len()),
            };
            charge.frames += frames;
            charge.bytes += frames * (prefix_len + payload_len);
        }
        charge
    }
}
