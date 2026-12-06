//! Caller-driven PEERSTORE IPC over a co-owned synchronous storage port.

use crate::connections::{Peers, Turn};
use gnunet_peerstore::{Client, Limits, Record, Request, Service, Storage};
use gnunet_resources::PackedSlot;
use gnunet_service_runtime::{
    connection::Connection,
    framing::{FrameInput, MAX_MESSAGE_SIZE, ReadStep},
};
use gnunet_types::Error;
use gnunet_wire::official::{MessageHeader, message_type};
use std::{
    fmt,
    task::{Context, Poll},
};

pub use gnunet_peerstore::Instance;

// Keep the transport replay service's previous iterator admission budget, with
// monitors using the same shared operation pool.
const OPERATIONS_PER_CLIENT: usize = 128;
// Bound work offered to any one physical stream before yielding to the owner.
const IO_SLICE_BYTES: usize = 32 * 1024;

/// An embedded official service reusing the caller's storage and event loop.
///
/// The caller owns storage availability and maintenance. A side effect never
/// outlives the poll that started it, while partial sockets and protocol cursors
/// remain attached across waits.
pub struct Server<'id> {
    peers: Peers<'id>,
    core: Service<'id, 'static, 'static>,
    requests: u64,
    turn: Activity,
    closed: bool,
}

impl fmt::Debug for Server<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Server")
            .field("clients", &self.clients())
            .field("requests", &self.requests)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
enum Activity {
    Connections,
    Scan,
}

impl Activity {
    const fn next(self) -> Self {
        match self {
            Self::Connections => Self::Scan,
            Self::Scan => Self::Connections,
        }
    }
}

enum Input {
    Accepted,
    WaitForStorage,
}

impl<'id> Server<'id> {
    /// Construct a bounded service without opening sockets or storage.
    ///
    /// # Errors
    ///
    /// Rejects an empty or unsupported connection and operation budget.
    pub fn new(instance: &'id mut Instance, maximum: usize) -> Result<Self, Error> {
        let operations = maximum
            .checked_mul(OPERATIONS_PER_CLIENT)
            .ok_or(Error::Capacity)?;
        let core = Service::new_growing(
            instance,
            maximum,
            operations,
            MAX_MESSAGE_SIZE,
            Limits::default(),
        )?;
        Ok(Self {
            peers: Peers::new(maximum)?,
            core,
            requests: 0,
            turn: Activity::Connections,
            closed: false,
        })
    }

    /// Admit a physical stream the caller has already authorized.
    ///
    /// # Errors
    ///
    /// Rejects admission after shutdown or if connection capacity is exhausted.
    pub fn admit(&mut self, connection: Connection) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        self.peers
            .admit(connection, &mut self.core, IO_SLICE_BYTES)?;
        Ok(())
    }

    /// Number of attached physical connections.
    #[must_use]
    pub fn clients(&self) -> usize {
        self.peers.len()
    }

    /// Number of complete accepted official requests.
    #[must_use]
    pub const fn requests(&self) -> u64 {
        self.requests
    }

    /// Report an actual commit that did not originate on this service's IPC.
    ///
    /// # Errors
    ///
    /// Refuses notification after shutdown or if the commit cannot be staged
    /// in the protocol core. An individual slow monitor is retired separately.
    pub fn externally_committed(&mut self, record: Record<'_>) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        self.core.externally_committed(record)
    }

    /// Poll one bounded connection or storage step.
    ///
    /// Pass no storage while another part of the owner has exclusive use of the
    /// backend. Buffered STOREs then keep their original input; other clients
    /// can continue socket writes and control processing.
    ///
    /// # Errors
    ///
    /// Returns a fatal storage or internal service error to the enclosing owner.
    /// A malformed request or broken socket retires only its own connection.
    pub fn poll_step(
        &mut self,
        cx: &mut Context<'_>,
        mut storage: Option<&mut impl Storage>,
    ) -> Poll<Result<(), Error>> {
        if self.closed {
            return Poll::Pending;
        }
        if let Some((client, _)) = self.core.fault() {
            let slot = self.peers.find(client).ok_or(Error::StaleGeneration)?;
            self.peers.retire(slot, &mut self.core)?;
            return Poll::Ready(Ok(()));
        }
        if self.core.progress()? {
            return Poll::Ready(Ok(()));
        }
        for _ in 0..2 {
            let turn = self.turn;
            self.turn = turn.next();
            let result = match turn {
                Activity::Connections => self.poll_connections(cx, storage.as_deref_mut()),
                Activity::Scan => match storage.as_deref() {
                    Some(storage) if self.scan(storage)? => Poll::Ready(Ok(())),
                    _ => Poll::Pending,
                },
            };
            if result.is_ready() {
                return result;
            }
        }
        Poll::Pending
    }

    fn scan(&mut self, storage: &impl Storage) -> Result<bool, Error> {
        let Some(request) = self.core.scan_request() else {
            return Ok(false);
        };
        let scan = request.scan;
        let result = storage.next(request.filter, scan.after());
        if let Err(error @ (Error::Storage | Error::OutcomeUnknown)) = result {
            return Err(error);
        }
        self.core.scan_started(scan)?;
        self.core.complete_scan(scan, result)?;
        Ok(true)
    }

    fn poll_connections(
        &mut self,
        cx: &mut Context<'_>,
        mut storage: Option<&mut impl Storage>,
    ) -> Poll<Result<(), Error>> {
        if self.peers.is_empty() {
            return Poll::Pending;
        }
        while let Some(client) = self.core.take_ready_output()? {
            self.peers.schedule_client(client);
        }
        if storage.is_some() {
            self.peers.wake_storage_waiter();
        }
        if self.peers.begin(cx.waker()) {
            while let Some((slot, waker)) = self.peers.next_ready() {
                let result = self.poll_peer(
                    &mut Context::from_waker(&waker),
                    slot,
                    storage.as_deref_mut(),
                );
                if result.is_ready() {
                    return result;
                }
            }
        }
        if self.peers.has_ready() || (storage.is_some() && self.peers.has_storage_waiters()) {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    fn poll_peer(
        &mut self,
        cx: &mut Context<'_>,
        slot: PackedSlot,
        mut storage: Option<&mut impl Storage>,
    ) -> Poll<Result<(), Error>> {
        let mut next = self.peers.get(slot).ok_or(Error::StaleGeneration)?.turn;
        for _ in 0..3 {
            let turn = next;
            next = turn.next();
            let peer = self.peers.get_mut(slot).ok_or(Error::StaleGeneration)?;
            let result = match turn {
                Turn::Write => match peer.io.poll_write(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(write)) => {
                        self.core.exposed(write.origin)?;
                        if write.complete {
                            self.core.written(write.origin)?;
                        }
                        Poll::Ready(Ok(()))
                    }
                    Poll::Ready(Err(_)) => self.retire(slot),
                },
                Turn::Read => self.poll_read(cx, slot, storage.as_deref_mut()),
                Turn::Queue => match peer.enqueue_reply(&mut self.core) {
                    Ok(Some(output)) => {
                        self.core.queued(output)?;
                        Poll::Ready(Ok(()))
                    }
                    Ok(None) | Err(Error::WouldBlock) => Poll::Pending,
                    Err(_) => self.retire(slot),
                },
            };
            if result.is_ready() {
                if let Some(peer) = self.peers.get_mut(slot) {
                    peer.turn = next;
                    self.peers.schedule(slot);
                }
                return result;
            }
        }
        Poll::Pending
    }

    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        slot: PackedSlot,
        storage: Option<&mut impl Storage>,
    ) -> Poll<Result<(), Error>> {
        let peer = self.peers.get_mut(slot).ok_or(Error::StaleGeneration)?;
        let client = peer.client;
        if let Some(input) = peer
            .io
            .with_frame_input(|input| receive(&mut self.core, client, input, storage))
        {
            return match input {
                Ok(Input::Accepted) => {
                    peer.io.release_frame();
                    self.peers.clear_storage_wait(slot);
                    self.requests = self.requests.checked_add(1).ok_or(Error::Overflow)?;
                    Poll::Ready(Ok(()))
                }
                Ok(Input::WaitForStorage) => {
                    self.peers.park_for_storage(slot)?;
                    Poll::Pending
                }
                Err(Error::WouldBlock) => Poll::Pending,
                Err(error @ (Error::Storage | Error::OutcomeUnknown)) => Poll::Ready(Err(error)),
                Err(_) => self.retire(slot),
            };
        }
        match peer.io.poll_read(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(ReadStep::Progress { .. })) => Poll::Ready(Ok(())),
            Poll::Ready(Ok(ReadStep::Eof) | Err(_)) => self.retire(slot),
        }
    }

    fn retire(&mut self, slot: PackedSlot) -> Poll<Result<(), Error>> {
        Poll::Ready(self.peers.retire(slot, &mut self.core).map(|_| ()))
    }

    /// Close all original streams and their operations.
    ///
    /// # Errors
    ///
    /// Returns the first inconsistent client state after closing every stream.
    pub fn shutdown(&mut self) -> Result<(), Error> {
        self.closed = true;
        let mut result = Ok(());
        while let Some(slot) = self.peers.last_slot() {
            let retired = self.peers.retire(slot, &mut self.core).map(|_| ());
            result = result.and(retired);
        }
        result
    }
}

fn receive<'id>(
    core: &mut Service<'id, '_, '_>,
    client: Client<'id>,
    mut input: FrameInput<'_>,
    storage: Option<&mut impl Storage>,
) -> Result<Input, Error> {
    if MessageHeader::decode(input.bytes())?.message_type() == message_type::PEERSTORE_STORE {
        let Some(storage) = storage else {
            return Ok(Input::WaitForStorage);
        };
        let (effect, frame) = core.begin_store_frame(client, &mut input)?;
        let envelope = frame.envelope()?;
        let committed = storage.store(envelope.record, envelope.options == 1);
        core.complete_store_frame(effect, &frame, committed)?;
        if let Err(Error::Storage) = committed {
            return Err(Error::Storage);
        }
    } else {
        core.receive_control(client, Request::decode(input.bytes())?)?;
    }
    Ok(Input::Accepted)
}
