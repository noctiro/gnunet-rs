//! Select original monitor recipients before encoding their notice.

use super::{Credit, Destination, Output};
use crate::service::{ClientId, Monitor, OutputBytes, bytes};
use alloc::{collections::VecDeque, vec::Vec};
use gnunet_types::Error;
use gnunet_wire::official::{OwnedFrame, dht::ipc};

/// A monitor observation's original recipient list. It can only shrink.
#[derive(Debug)]
pub struct MonitorRecipients<'id> {
    selection: Selection,
    clients: VecDeque<ClientId<'id>>,
}

impl<'id> MonitorRecipients<'id> {
    /// Next original connection in registration order.
    #[must_use]
    pub fn front(&self) -> Option<ClientId<'id>> {
        self.clients.front().copied()
    }

    /// Remove the next recipient after admission or retirement of its connection.
    pub fn pop_front(&mut self) -> Option<ClientId<'id>> {
        self.clients.pop_front()
    }

    /// Remaining original connections.
    #[must_use]
    pub fn len(&self) -> usize {
        self.clients.len()
    }

    /// Whether all original recipients have been handed off or retired.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.clients.is_empty()
    }

    pub(in crate::service) fn disconnect(&mut self, client: ClientId<'id>) {
        self.clients.retain(|recipient| *recipient != client);
    }

    pub(in crate::service) fn clients(&self) -> impl Iterator<Item = ClientId<'id>> + '_ {
        self.clients.iter().copied()
    }

    pub(in crate::service) fn retain_matching(&mut self, monitors: &[Monitor<'id>]) {
        let selection = &self.selection;
        self.clients.retain(|client| {
            monitors
                .iter()
                .any(|monitor| monitor.client == *client && selection.matches(monitor))
        });
    }
}

#[derive(Clone, Copy, Debug)]
enum Event {
    Get,
    Result,
    Put,
}

#[derive(Debug)]
struct Selection {
    event: Event,
    kind: u32,
    key: [u8; 64],
}

impl Selection {
    fn matches(&self, m: &Monitor<'_>) -> bool {
        (m.kind == 0 || m.kind == self.kind)
            && m.key.is_none_or(|key| key == self.key)
            && match self.event {
                Event::Get => m.get != 0,
                Event::Result => m.result != 0,
                Event::Put => m.put != 0,
            }
    }
}

pub(in crate::service) enum Observation<'a> {
    Get(ipc::MonitorGet<'a>),
    Put(ipc::MonitorPut<'a>),
    Result(ipc::MonitorResult<'a>),
}

pub(in crate::service) struct Observed<'id> {
    pub recipients: MonitorRecipients<'id>,
    pub bytes: Vec<u8>,
}

pub(in crate::service) struct MonitorPrefix<'id> {
    pub recipients: MonitorRecipients<'id>,
    pub prefix: OutputBytes,
}

impl core::fmt::Debug for MonitorPrefix<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MonitorPrefix")
            .field("recipients", &self.recipients)
            .field("prefix_len", &self.prefix.len())
            .finish()
    }
}

pub(in crate::service) struct MonitorPlan<'data, 'id> {
    notice: Observation<'data>,
    recipients: MonitorRecipients<'id>,
    len: usize,
}

impl<'id> MonitorPlan<'_, 'id> {
    pub(in crate::service) fn encode(self) -> Result<Observed<'id>, Error> {
        let mut bytes = bytes(self.len)?;
        match self.notice {
            Observation::Get(m) => m.encode(&mut bytes)?,
            Observation::Put(m) => m.encode(&mut bytes)?,
            Observation::Result(m) => m.encode(&mut bytes)?,
        };
        Ok(Observed {
            recipients: self.recipients,
            bytes,
        })
    }

    pub(in crate::service) fn encode_prefix(self) -> Result<MonitorPrefix<'id>, Error> {
        let mut prefix = bytes(self.len - self.notice.payload_len())?;
        match self.notice {
            Observation::Get(m) => m.encode(&mut prefix)?,
            Observation::Put(m) => m.encode_prefix(&mut prefix)?,
            Observation::Result(m) => m.encode_prefix(&mut prefix)?,
        };
        Ok(MonitorPrefix {
            recipients: self.recipients,
            prefix: OutputBytes::owned(OwnedFrame::new(prefix)),
        })
    }
}

impl<'id> From<Observed<'id>> for Output<'id> {
    fn from(observation: Observed<'id>) -> Self {
        Self {
            destination: Destination::Monitors(observation.recipients),
            bytes: OutputBytes::owned(OwnedFrame::new(observation.bytes)),
        }
    }
}

impl<'data> Observation<'data> {
    fn payload_len(&self) -> usize {
        match self {
            Self::Get(_) => 0,
            Self::Put(m) => m.payload.len(),
            Self::Result(m) => m.payload.len(),
        }
    }

    pub(in crate::service) fn prepare<'id>(
        self,
        monitors: &[Monitor<'id>],
        credit: Credit,
    ) -> Result<Option<Observed<'id>>, Error> {
        self.plan(monitors, credit)?
            .map(MonitorPlan::encode)
            .transpose()
    }

    pub(in crate::service) fn plan<'id>(
        self,
        monitors: &[Monitor<'id>],
        credit: Credit,
    ) -> Result<Option<MonitorPlan<'data, 'id>>, Error> {
        let (event, kind, key) = match &self {
            Self::Get(m) => (Event::Get, m.block_type, m.key),
            Self::Put(m) => (Event::Put, m.block_type, m.key),
            Self::Result(m) => (Event::Result, m.block_type, m.key),
        };
        let selection = Selection {
            event,
            kind,
            key: *key,
        };
        let mut clients = VecDeque::new();
        for monitor in monitors.iter().filter(|m| selection.matches(m)) {
            if clients.contains(&monitor.client) {
                continue;
            }
            if clients.len() == credit.frames {
                return Err(Error::Capacity);
            }
            clients.try_reserve(1).map_err(|_| Error::Capacity)?;
            clients.push_back(monitor.client);
        }
        if clients.is_empty() {
            return Ok(None);
        }
        let len = match &self {
            Self::Get(_) => ipc::GET_FIXED_LEN,
            Self::Put(m) => m.encoded_len()?,
            Self::Result(m) => m.encoded_len()?,
        };
        credit.check(clients.len(), len)?;
        Ok(Some(MonitorPlan {
            notice: self,
            recipients: MonitorRecipients { selection, clients },
            len,
        }))
    }
}
