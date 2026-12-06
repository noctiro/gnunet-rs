//! A task owns its cancellation until the provider acknowledges quiescence.

use crate::types::{Brand, Key};
use crate::{ClientId, DHT_REPLICATION, Error, JobId, QueryKind, SearchQuery, Work};
use alloc::{sync::Arc, vec::Vec};
use gnunet_regex::{Hash, accept::AcceptMaterial};

/// Allocate two private coordinates together, so starting cancellation has no
/// allocation or sequence to obtain after native work has started.
pub(super) struct JobKey(Key);

impl JobKey {
    pub(super) fn allocate(brand: &Arc<Brand>, next: &mut u64) -> Result<Self, Error> {
        let sequence = *next;
        *next = sequence
            .checked_add(2)
            .ok_or(gnunet_types::Error::Overflow)?;
        Ok(Self(Key {
            brand: brand.clone(),
            sequence,
        }))
    }

    fn target(&self) -> JobId {
        JobId(self.0.clone())
    }

    fn cancel_sequence(&self) -> u64 {
        self.0.sequence + 1
    }

    fn cancel(&self) -> JobId {
        JobId(Key {
            brand: self.0.brand.clone(),
            sequence: self.cancel_sequence(),
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Phase {
    Planned,
    Issued,
    Active,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum AnnStep {
    State,
    Sign,
    Accept,
}

#[derive(Clone, Copy)]
pub(super) enum Role {
    Ann {
        cycle: u64,
        record: usize,
        step: AnnStep,
    },
    Search,
}

pub(super) enum Kind {
    Put {
        key: Hash,
        kind: QueryKind,
        expires: u64,
        body: Vec<u8>,
        counted: bool,
    },
    Get {
        query: SearchQuery,
        xquery: Vec<u8>,
        traversal: bool,
        counted: bool,
    },
    Sign {
        peer: [u8; 32],
        generation: u64,
        material: AcceptMaterial,
    },
}

impl Kind {
    pub(super) fn unreserved_bytes(&self) -> usize {
        match self {
            Self::Get { xquery, .. } => xquery.len(),
            // The live announcement owns capacity for its single publication job.
            Self::Put { .. } | Self::Sign { .. } => 0,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Cancellation {
    Ready,
    Issued,
}

pub(super) enum State {
    Running {
        phase: Phase,
        role: Role,
        kind: Kind,
    },
    Stopping {
        cancel: Cancellation,
        target: Option<Kind>,
    },
}

pub(super) struct Job {
    key: JobKey,
    pub(super) client: ClientId,
    pub(super) state: State,
}

impl Job {
    pub(super) fn planned(key: JobKey, client: ClientId, role: Role, kind: Kind) -> Self {
        Self {
            key,
            client,
            state: State::Running {
                phase: Phase::Planned,
                role,
                kind,
            },
        }
    }

    pub(super) fn sequence(&self) -> u64 {
        self.key.0.sequence
    }

    pub(super) fn cancel_matches(&self, sequence: u64) -> bool {
        self.stopping() && self.key.cancel_sequence() == sequence
    }

    pub(super) fn kind(&self) -> Option<&Kind> {
        match &self.state {
            State::Running { kind, .. } => Some(kind),
            State::Stopping { target, .. } => target.as_ref(),
        }
    }

    pub(super) fn into_kind(self) -> Option<Kind> {
        match self.state {
            State::Running { kind, .. } => Some(kind),
            State::Stopping { target, .. } => target,
        }
    }

    pub(super) fn stopping(&self) -> bool {
        matches!(self.state, State::Stopping { .. })
    }

    pub(super) fn announcement(&self) -> bool {
        matches!(
            self.state,
            State::Running {
                role: Role::Ann { .. },
                ..
            }
        )
    }

    pub(super) fn pending(&self) -> usize {
        match &self.state {
            State::Running { .. } => 1,
            State::Stopping { target, .. } => 1 + usize::from(target.is_some()),
        }
    }

    /// False means nothing left the core and the row can be dropped now.
    pub(super) fn stop(&mut self) -> bool {
        match &self.state {
            State::Running {
                phase: Phase::Planned,
                ..
            } => false,
            State::Stopping { .. } => true,
            State::Running { .. } => {
                let cancellation = State::Stopping {
                    cancel: Cancellation::Ready,
                    target: None,
                };
                if let State::Running { kind, .. } =
                    ::core::mem::replace(&mut self.state, cancellation)
                {
                    self.state = State::Stopping {
                        cancel: Cancellation::Ready,
                        target: Some(kind),
                    };
                }
                true
            }
        }
    }

    pub(super) fn issue_cancel(&mut self) -> Option<Work<'static>> {
        let State::Stopping { cancel, .. } = &mut self.state else {
            return None;
        };
        if *cancel != Cancellation::Ready {
            return None;
        }
        *cancel = Cancellation::Issued;
        Some(Work::Retire {
            job: self.key.cancel(),
            client: self.client.clone(),
            target: self.key.target(),
        })
    }

    pub(super) fn issue(&mut self, sign_ready: bool) -> Option<Work<'_>> {
        let State::Running { phase, kind, .. } = &mut self.state else {
            return None;
        };
        if *phase != Phase::Planned || !sign_ready && matches!(kind, Kind::Sign { .. }) {
            return None;
        }
        *phase = Phase::Issued;
        let job = self.key.target();
        let client = self.client.clone();
        Some(match kind {
            Kind::Put {
                key,
                kind,
                expires,
                body,
                ..
            } => Work::Put {
                job,
                client,
                key: *key,
                kind: kind.block_type(),
                options: kind.options(),
                replication: DHT_REPLICATION,
                expires: *expires,
                block: body,
            },
            Kind::Get { query, xquery, .. } => Work::Get {
                job,
                client,
                key: *query.key(),
                kind: query.kind().block_type(),
                options: query.kind().options(),
                replication: DHT_REPLICATION,
                xquery,
            },
            Kind::Sign { peer, material, .. } => Work::Sign {
                job,
                client,
                peer: *peer,
                material: material.view(),
            },
        })
    }
}
