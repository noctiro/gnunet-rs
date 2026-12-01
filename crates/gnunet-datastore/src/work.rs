//! Admission and completion for hosts that yield during backend operations.

use super::{
    ClientId, ENTRY_OVERHEAD, Entropy, Fault, Instance, ReplyAction, STATUS_BUFFER_BYTES, Service,
    required_output,
};
use crate::backend::{Backend, Put, PutPolicy, PutReport, SelectedValue, Selection, Usage};
use gnunet_types::Error;
use gnunet_wire::official::{
    AbsoluteTime, HEADER_LEN,
    datastore::{DATA_LEN, DataHeader, MAX_VALUE_BYTES, Request},
};

/// One admitted operation. The command borrows the original immutable request.
pub enum Command<'request> {
    /// Insert or merge using the policy captured at admission.
    Put(Put<'request>, PutPolicy),
    /// Remove the exact key and bytes.
    Remove {
        /// Original datastore key.
        key: &'request [u8; 64],
        /// Original value.
        value: &'request [u8],
    },
    /// Select using the original parameters and, when needed, sampled entropy.
    Select(Selection<'request>, u64),
}

impl Command<'_> {
    fn kind(&self) -> Kind {
        match self {
            Self::Put(..) => Kind::Put,
            Self::Remove { .. } => Kind::Remove,
            Self::Select(..) => Kind::Select,
        }
    }

    /// Run this command once against its original backend. For a selection,
    /// the exact row is reserved for reading by the service in `finish`.
    pub fn execute<B: Backend>(self, backend: &mut B) -> Completion<B::Selected<'_>, B::Error> {
        match self {
            Self::Put(put, policy) => Completion::Put(backend.put(put, policy)),
            Self::Remove { key, value } => Completion::Remove(backend.remove(key, value)),
            Self::Select(selection, random) => {
                Completion::Select(backend.select(selection, random))
            }
        }
    }
}

/// The backend result for an admitted command. Selection bodies have yet to be
/// read into reply storage.
pub enum Completion<S, E> {
    /// The PUT and its reclamation have settled.
    Put(Result<PutReport, E>),
    /// The removal has settled.
    Remove(Result<bool, E>),
    /// The original selected row, before reading or decrementing its score.
    Select(Result<Option<S>, E>),
}

/// Output storage for one original reply, provided by the caller or host.
pub trait ReplyBuffer {
    /// Make room for this reply size. Repeating the same size must reuse its
    /// prepared storage so a status response remains available after a commit.
    ///
    /// # Errors
    /// Returns an error if the requested size cannot be prepared.
    fn prepare(&mut self, bytes: usize) -> Result<&mut [u8], Error>;
}

impl ReplyBuffer for [u8] {
    fn prepare(&mut self, bytes: usize) -> Result<&mut [u8], Error> {
        self.get_mut(..bytes).ok_or(Error::Capacity)
    }
}

fn prepare(buffer: &mut (impl ReplyBuffer + ?Sized), length: usize) -> Result<&mut [u8], Error> {
    buffer
        .prepare(length)?
        .get_mut(..length)
        .ok_or(Error::Capacity)
}

/// The exact original command, scoped to one service owner.
#[derive(Debug)]
pub struct WorkId<'id> {
    owner: &'id Instance,
    serial: u64,
}

/// Immediate service reply or one command to run through the matching backend.
pub enum Dispatch<'id, 'request, E> {
    /// Admission produced the complete response or no-response disposition.
    Reply(ReplyAction<E>),
    /// Complete or cancel this exact operation before admitting another command.
    Run {
        /// Original operation identifier.
        id: WorkId<'id>,
        /// The validated operation and its captured policy.
        command: Command<'request>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Put,
    Remove,
    Select,
}

pub(super) struct Pending {
    pub(super) client: u64,
    kind: Kind,
    hint: AbsoluteTime,
}

impl<S: SelectedValue, E> Completion<S, E> {
    /// Exact bytes required for a DATA reply, or the status/header preflight.
    pub fn output_bytes(&self) -> Result<usize, Error> {
        match self {
            Self::Select(Ok(Some(selected))) => {
                let length = selected.value_bytes();
                if length > MAX_VALUE_BYTES {
                    return Err(Error::TooLarge);
                }
                Ok(DATA_LEN + length)
            }
            Self::Select(_) => Ok(HEADER_LEN),
            Self::Put(_) | Self::Remove(_) => Ok(STATUS_BUFFER_BYTES),
        }
    }

    fn kind(&self) -> Kind {
        match self {
            Self::Put(_) => Kind::Put,
            Self::Remove(_) => Kind::Remove,
            Self::Select(_) => Kind::Select,
        }
    }
}

impl<'id> Service<'id, '_> {
    /// Admit a validated official request once. Supply authoritative backend
    /// usage for reservation admission. A pending command excludes all other
    /// admissions and maintenance until it settles. Selection requires only
    /// header space at admission; the final reply is sized in `finish`.
    pub fn begin<'request, E>(
        &mut self,
        client: ClientId<'id>,
        request: Request<'request>,
        usage: impl FnOnce() -> Usage,
        output: &mut [u8],
        now: AbsoluteTime,
        entropy: &mut impl Entropy,
    ) -> Result<Dispatch<'id, 'request, E>, Error> {
        self.admit(client, request, usage, output, now, entropy)
    }

    /// Process one complete typed official request in a single caller buffer.
    /// Framing and capacity checks precede reservation or backend side effects.
    pub fn handle<B: Backend>(
        &mut self,
        client: ClientId<'id>,
        request: Request<'_>,
        backend: &mut B,
        output: &mut [u8],
        now: AbsoluteTime,
        entropy: &mut impl Entropy,
    ) -> Result<ReplyAction<B::Error>, Error> {
        self.handle_buffer(client, request, backend, output, now, entropy)
    }

    /// Process a request using reply storage that can grow to the actual DATA
    /// size. The backend reads the payload directly into that reply.
    ///
    /// # Errors
    /// Returns framing, admission or output errors. A refused reply buffer
    /// prevents reading the selected body or changing its replication score.
    pub fn handle_buffer<B: Backend>(
        &mut self,
        client: ClientId<'id>,
        request: Request<'_>,
        backend: &mut B,
        output: &mut (impl ReplyBuffer + ?Sized),
        now: AbsoluteTime,
        entropy: &mut impl Entropy,
    ) -> Result<ReplyAction<B::Error>, Error> {
        match self.admit(client, request, || backend.usage(), output, now, entropy)? {
            Dispatch::Reply(reply) => Ok(reply),
            Dispatch::Run { id, command } => {
                self.finish_buffer(&id, command.execute(backend), output)
            }
        }
    }

    fn admit<'request, E>(
        &mut self,
        client: ClientId<'id>,
        request: Request<'request>,
        usage: impl FnOnce() -> Usage,
        output: &mut (impl ReplyBuffer + ?Sized),
        now: AbsoluteTime,
        entropy: &mut impl Entropy,
    ) -> Result<Dispatch<'id, 'request, E>, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if self.fenced {
            return Err(Error::OutcomeUnknown);
        }
        self.validate_client(client)?;
        if self.work.is_some() {
            return Err(Error::WouldBlock);
        }
        request.encoded_len()?;
        let output = prepare(output, required_output(request))?;
        let hint = self.min_expiration;
        let reply = |action: Result<ReplyAction<E>, Error>| action.map(Dispatch::Reply);
        let command = match request {
            Request::Reserve { amount, entries } => {
                return reply(self.reserve(client, amount, entries, usage(), output));
            }
            Request::Release { reservation } => {
                if !self.reservations.release(client.serial, reservation)? {
                    return reply(self.status(
                        output,
                        -1,
                        Some(b"Could not find matching reservation\0"),
                        hint,
                        None,
                    ));
                }
                return reply(self.status(output, 1, None, hint, None));
            }
            Request::Drop => {
                self.drop_on_shutdown = true;
                return Ok(Dispatch::Reply(ReplyAction::NoReply));
            }
            Request::Put(data) => {
                // An admitted PUT consumes the covered quota once, including
                // when it merges, is cancelled, or fails before backend commit.
                if data.reservation != 0 {
                    let charge = (data.value.len() as u64)
                        .checked_add(ENTRY_OVERHEAD)
                        .ok_or(Error::Overflow)?;
                    if !self
                        .reservations
                        .spend(client.serial, data.reservation, charge)?
                    {
                        return reply(self.status(
                            output,
                            -1,
                            Some(b"Could not find matching reservation\0"),
                            hint,
                            None,
                        ));
                    }
                }
                if data.value.len() > self.config.max_value_bytes {
                    return reply(self.status(output, -1, Some(b"Data too large\0"), hint, None));
                }
                let random = match entropy.next_u64() {
                    Ok(random) => random,
                    Err(error) => {
                        return reply(self.status(
                            output,
                            -1,
                            Some(b"Randomness unavailable\0"),
                            hint,
                            Some(Fault::Entropy(error)),
                        ));
                    }
                };
                let quota = self.policy(
                    now,
                    self.reservations.total(),
                    self.config.max_put_evictions,
                )?;
                Command::Put(
                    Put {
                        key: data.key,
                        kind: data.kind,
                        priority: data.priority,
                        anonymity: data.anonymity,
                        replication: data.replication,
                        expiration: data.expiration,
                        value: data.value,
                    },
                    PutPolicy {
                        ceiling_bytes: quota.ceiling_bytes,
                        target_bytes: quota.target_bytes,
                        now,
                        max_evictions: quota.max_evictions,
                        random,
                    },
                )
            }
            Request::Remove { key, value } => Command::Remove { key, value },
            Request::Get {
                key,
                kind,
                next_uid,
                random,
            } => {
                let selection = Selection::Get {
                    key,
                    kind,
                    next_uid,
                    random,
                };
                let bits = if random {
                    match entropy.next_u64() {
                        Ok(bits) => bits,
                        Err(error) => {
                            return reply(self.empty(output, Some(Fault::Entropy(error))));
                        }
                    }
                } else {
                    0
                };
                Command::Select(selection, bits)
            }
            Request::ZeroAnonymity { kind, next_uid } => {
                Command::Select(Selection::ZeroAnonymity { kind, next_uid }, 0)
            }
            Request::Replication => {
                let bits = match entropy.next_u64() {
                    Ok(bits) => bits,
                    Err(error) => return reply(self.empty(output, Some(Fault::Entropy(error)))),
                };
                Command::Select(Selection::Replication, bits)
            }
        };
        let serial = self.work_serial.checked_add(1).ok_or(Error::Overflow)?;
        self.work_serial = serial;
        self.work = Some(Pending {
            client: client.serial,
            kind: command.kind(),
            hint,
        });
        Ok(Dispatch::Run {
            id: WorkId {
                owner: self.owner,
                serial,
            },
            command,
        })
    }

    fn original(&self, id: &WorkId<'id>) -> Result<&Pending, Error> {
        self.work
            .as_ref()
            .filter(|_| core::ptr::eq(id.owner, self.owner) && id.serial == self.work_serial)
            .ok_or(Error::Stale)
    }

    /// Retire a command after the backend confirms cancellation before any
    /// authoritative mutation. An uncertain outcome goes through `finish`.
    pub fn cancel(&mut self, id: &WorkId<'id>) -> Result<(), Error> {
        self.original(id)?;
        self.work = None;
        Ok(())
    }

    /// Settle the original command and encode its official reply.
    ///
    /// # Errors
    /// Stale or mismatched completions leave the original command pending. A
    /// short DATA destination abandons the selection before it has any effect.
    pub fn finish<S: SelectedValue>(
        &mut self,
        id: &WorkId<'id>,
        completion: Completion<S, S::Error>,
        output: &mut [u8],
    ) -> Result<ReplyAction<S::Error>, Error> {
        self.finish_buffer(id, completion, output)
    }

    fn finish_buffer<S: SelectedValue>(
        &mut self,
        id: &WorkId<'id>,
        completion: Completion<S, S::Error>,
        output: &mut (impl ReplyBuffer + ?Sized),
    ) -> Result<ReplyAction<S::Error>, Error> {
        let original = self.original(id)?;
        if completion.kind() != original.kind {
            return Err(Error::Conflict);
        }
        let hint = original.hint;
        let required = match completion.output_bytes() {
            Ok(required) => required,
            Err(error) => {
                self.work = None;
                return Err(error);
            }
        };
        let output = match prepare(output, required) {
            Ok(output) => output,
            Err(error) => {
                if matches!(completion, Completion::Select(Ok(Some(_)))) {
                    self.work = None;
                }
                return Err(error);
            }
        };
        self.work = None;
        match completion {
            Completion::Put(Ok(report)) => {
                self.record_hint(report.maintenance);
                self.status(output, 1, None, hint, None)
            }
            Completion::Remove(Ok(true)) => self.status(output, 1, None, hint, None),
            Completion::Remove(Ok(false)) => {
                self.status(output, 0, Some(b"Content not found\0"), hint, None)
            }
            Completion::Put(Err(error)) | Completion::Remove(Err(error)) => {
                self.backend_failure(error, output, Some(-1), hint)
            }
            Completion::Select(Ok(Some(selected))) => {
                let meta = selected.metadata();
                DataHeader {
                    reservation: 0,
                    kind: meta.kind,
                    priority: meta.priority,
                    anonymity: meta.anonymity,
                    replication: meta.replication,
                    uid: meta.uid,
                    expiration: meta.expiration,
                    key: &meta.key,
                }
                .encode_response(output)?;
                match selected.read(&mut output[DATA_LEN..]) {
                    Ok(()) => Ok(ReplyAction::Reply {
                        bytes: required,
                        fault: None,
                    }),
                    Err(error) => self.backend_failure(error, output, None, hint),
                }
            }
            Completion::Select(Ok(None)) => self.empty(output, None),
            Completion::Select(Err(error)) => self.backend_failure(error, output, None, hint),
        }
    }
}
