//! CORE notification subscriptions and their ordered recipients.

use gnunet_types::Error;
use gnunet_wire::official::core::{self, Direction, MessageTypes};

#[derive(Clone, Copy)]
pub(super) enum View {
    Full,
    Header,
}

impl View {
    fn is_full(self) -> bool {
        matches!(self, Self::Full)
    }
}

enum Inbound {
    All,
    Registered {
        kinds: Box<[u16]>,
        fallback: Option<View>,
    },
}

pub(super) struct Subscription {
    inbound: Option<Inbound>,
    outbound: Option<View>,
}

impl Subscription {
    pub(super) fn new(options: u32, types: MessageTypes<'_>) -> Result<Self, Error> {
        let inbound = if options & core::FULL_INBOUND != 0 || (types.is_empty() && options != 0) {
            Some(Inbound::All)
        } else if types.is_empty() {
            None
        } else {
            let mut kinds = Vec::new();
            kinds
                .try_reserve_exact(types.len())
                .map_err(|_| Error::Capacity)?;
            kinds.extend(types.iter());
            kinds.sort_unstable();
            kinds.dedup();
            Some(Inbound::Registered {
                kinds: kinds.into_boxed_slice(),
                fallback: (options & core::HEADER_INBOUND != 0).then_some(View::Header),
            })
        };
        let outbound = if options & core::FULL_OUTBOUND != 0 {
            Some(View::Full)
        } else {
            (options & core::HEADER_OUTBOUND != 0).then_some(View::Header)
        };
        Ok(Self { inbound, outbound })
    }

    pub(super) fn inbound(&self, kind: u16) -> Option<View> {
        match self.inbound.as_ref()? {
            Inbound::All => Some(View::Full),
            Inbound::Registered { kinds, fallback } => {
                if kinds.binary_search(&kind).is_ok() {
                    Some(View::Full)
                } else {
                    *fallback
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Recipient {
    pub(super) id: u64,
    pub(super) view: View,
}

fn remove_id(ids: &mut Vec<u64>, id: u64) {
    if let Ok(index) = ids.binary_search(&id) {
        ids.remove(index);
    }
}

#[derive(Default)]
pub(super) struct Audience {
    recipients: Vec<Recipient>,
    full: usize,
}

impl Audience {
    pub(super) fn recipients(&self) -> &[Recipient] {
        &self.recipients
    }

    pub(super) fn sharing_candidates(&self) -> (bool, bool) {
        (self.full > 1, self.recipients.len() - self.full > 1)
    }

    fn insert(&mut self, recipient: Recipient) {
        let index = self
            .recipients
            .partition_point(|other| other.id < recipient.id);
        self.recipients.insert(index, recipient);
        self.full += usize::from(recipient.view.is_full());
    }

    fn remove(&mut self, id: u64) {
        if let Ok(index) = self.recipients.binary_search_by_key(&id, |row| row.id) {
            self.full -= usize::from(self.recipients.remove(index).view.is_full());
        }
    }

    fn replace(&mut self, recipients: impl Iterator<Item = Recipient>) {
        self.recipients.clear();
        self.full = 0;
        self.recipients
            .extend(recipients.inspect(|row| self.full += usize::from(row.view.is_full())));
    }

    fn retain(&mut self, mut keep: impl FnMut(Recipient) -> bool) {
        self.recipients.retain(|&row| {
            if keep(row) {
                true
            } else {
                self.full -= usize::from(row.view.is_full());
                false
            }
        });
    }
}

#[derive(Default)]
pub(super) struct Routes {
    monitors: Vec<u64>,
    inbound: Vec<u64>,
    inbound_kind: Option<u16>,
    inbound_recipients: Audience,
    outbound: Audience,
}

impl Routes {
    pub(super) fn add_monitor(&mut self, id: u64) -> Result<(), Error> {
        self.monitors.try_reserve(1).map_err(|_| Error::Capacity)?;
        let index = self.monitors.partition_point(|&other| other < id);
        self.monitors.insert(index, id);
        Ok(())
    }

    pub(super) fn add(&mut self, id: u64, subscription: &Subscription) -> Result<(), Error> {
        if subscription.inbound.is_some() {
            self.inbound.try_reserve(1).map_err(|_| Error::Capacity)?;
            // Any registered inbound client may match this message type.
            let recipients = &mut self.inbound_recipients.recipients;
            recipients
                .try_reserve(self.inbound.len() + 1 - recipients.len())
                .map_err(|_| Error::Capacity)?;
        }
        if subscription.outbound.is_some() {
            self.outbound
                .recipients
                .try_reserve(1)
                .map_err(|_| Error::Capacity)?;
        }
        if subscription.inbound.is_some() {
            let index = self.inbound.partition_point(|&other| other < id);
            self.inbound.insert(index, id);
            self.inbound_kind = None;
        }
        if let Some(view) = subscription.outbound {
            self.outbound.insert(Recipient { id, view });
        }
        Ok(())
    }

    pub(super) fn remove(&mut self, id: u64) {
        remove_id(&mut self.monitors, id);
        remove_id(&mut self.inbound, id);
        self.inbound_recipients.remove(id);
        self.outbound.remove(id);
    }

    pub(super) fn retain_monitors(&mut self, mut keep: impl FnMut(u64) -> bool) {
        self.monitors.retain(|&id| keep(id));
    }

    pub(super) fn has_recipients(&self, direction: Direction) -> bool {
        match direction {
            Direction::Inbound => !self.inbound.is_empty(),
            Direction::Outbound => !self.outbound.recipients().is_empty(),
        }
    }

    pub(super) fn recipients(
        &mut self,
        direction: Direction,
        kind: u16,
        mut inbound: impl FnMut(u64) -> Option<View>,
    ) -> &Audience {
        match direction {
            Direction::Outbound => &self.outbound,
            Direction::Inbound => {
                if self.inbound_kind != Some(kind) {
                    self.inbound_recipients.replace(
                        self.inbound
                            .iter()
                            .filter_map(|&id| inbound(id).map(|view| Recipient { id, view })),
                    );
                    self.inbound_kind = Some(kind);
                }
                &self.inbound_recipients
            }
        }
    }

    /// A rejected recipient closes its original link and loses both routes.
    pub(super) fn retain_recipients(
        &mut self,
        direction: Direction,
        mut keep: impl FnMut(Recipient) -> bool,
    ) {
        let (active, other) = match direction {
            Direction::Inbound => (&mut self.inbound_recipients, &mut self.outbound),
            Direction::Outbound => (&mut self.outbound, &mut self.inbound_recipients),
        };
        active.retain(|row| {
            if keep(row) {
                true
            } else {
                remove_id(&mut self.inbound, row.id);
                other.remove(row.id);
                false
            }
        });
    }
}
