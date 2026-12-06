//! Accepted application connections and their original requests and writes.

use super::*;
use gnunet_reclaim::business::Incoming;
use gnunet_resources::{PackedSlot, reclaim_sparse, try_reserve_bounded};
use gnunet_service_runtime::{
    accepted::{AcceptedConnection, SocketEvent},
    framing::{Class, Framed, ReadStep, ReceiveStorage},
    service::PeerAddress,
};
use gnunet_types::Rejected;

#[derive(Clone, Copy, Eq, PartialEq)]
struct Origin {
    client: u64,
    job: Tag,
    sequence: u64,
    rid: u32,
}

struct OutputSend {
    origin: Origin,
    token: Output,
}

struct Link {
    rid: u32,
    tag: Tag,
    prepared: bool,
}

#[derive(Default)]
pub(super) struct Requests {
    by_rid: Vec<Link>,
    first_output: Option<Tag>,
}

impl Requests {
    fn position(&self, rid: u32) -> Result<usize, usize> {
        self.by_rid.binary_search_by_key(&rid, |link| link.rid)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.by_rid.is_empty()
    }

    fn track_first_output(&mut self) {
        self.first_output = self
            .by_rid
            .iter()
            .filter(|link| link.prepared)
            .map(|link| link.tag)
            .min_by_key(|tag| tag.slot);
    }

    fn link_mut(&mut self, rid: u32, tag: Tag) -> Result<&mut Link, Fault> {
        let index = self.position(rid).map_err(|_| Fault::StaleGeneration)?;
        let link = &mut self.by_rid[index];
        if link.tag != tag {
            return Err(Fault::StaleGeneration);
        }
        Ok(link)
    }

    fn set_prepared(&mut self, rid: u32, tag: Tag, ready: bool) -> Result<bool, Fault> {
        let link = self.link_mut(rid, tag)?;
        if link.prepared == ready {
            return Ok(false);
        }
        link.prepared = ready;
        if ready && self.first_output.is_none_or(|first| tag.slot < first.slot) {
            self.first_output = Some(tag);
        } else if !ready && self.first_output == Some(tag) {
            self.track_first_output();
        }
        Ok(ready)
    }

    pub(super) fn unlink(&mut self, rid: u32, tag: Tag) -> Result<(), Fault> {
        let index = self.position(rid).map_err(|_| Fault::StaleGeneration)?;
        if self.by_rid[index].tag != tag {
            return Err(Fault::StaleGeneration);
        }
        self.by_rid.remove(index);
        if self.first_output == Some(tag) {
            self.track_first_output();
        }
        reclaim_sparse(&mut self.by_rid);
        Ok(())
    }
}

pub(super) struct Peer {
    pub(super) client: Client,
    pub(super) requests: Requests,
    io: Framed<Origin>,
    read_first: bool,
    output: Option<OutputSend>,
}

impl Peer {
    pub(super) fn mark_output(
        &mut self,
        rid: u32,
        tag: Tag,
        prepared: bool,
    ) -> Result<bool, Fault> {
        let became_ready = self.requests.set_prepared(rid, tag, prepared)?;
        Ok(became_ready && self.output.is_none())
    }
}

impl Server<'_, '_> {
    /// Enforce the configured ACL and kernel Unix credentials, then adopt the
    /// original framed connection.
    pub fn admit(
        &mut self,
        accepted: AcceptedConnection,
        observe: &mut impl FnMut(Event),
    ) -> Result<Option<Client>, Error> {
        let (connection, address, diagnostics) = accepted.into_parts();
        for diagnostic in diagnostics {
            observe(Event::Socket(SocketEvent::Diagnostic(diagnostic)));
        }
        let allowed = match address {
            PeerAddress::Tcp(peer) => self.ports.options.access.allows(peer.ip()),
            PeerAddress::Unix => self.ports.unix.allows(&connection)?,
        };
        if !allowed {
            drop(connection);
            observe(Event::Rejected(address));
            return Ok(None);
        }
        if self.shutdown.is_some() {
            return Err(Fault::Closed.into());
        }
        let serial = self.next_client.checked_add(1).ok_or(Fault::Overflow)?;
        let first_until = Instant::now()
            .checked_add(self.limits.first_input)
            .ok_or(Fault::Overflow)?;
        let slot = self.peers.insert(first_until, |slot| {
            Ok(Peer {
                client: Client {
                    domain: self.domain.clone(),
                    id: ClientId { slot, serial },
                },
                requests: Requests::default(),
                io: Framed::with_receive_storage(
                    connection,
                    self.limits.framing(),
                    ReceiveStorage::TransferLarge,
                )?,
                read_first: false,
                output: None,
            })
        })?;
        let client = self.peers.get(slot).ok_or(Fault::Stale)?.client.clone();
        self.next_client = serial;
        self.report.accepted = self.report.accepted.saturating_add(1);
        observe(Event::Accepted(client.clone()));
        Ok(Some(client))
    }

    pub(super) fn close_peer(
        &mut self,
        slot: PackedSlot,
        cause: CloseCause,
        observe: &mut impl FnMut(Event),
    ) {
        let Some(mut peer) = self.peers.remove(slot) else {
            return;
        };
        let retired = peer
            .io
            .front_origin()
            .map(|origin| (origin, peer.io.written_prefix_bytes()));
        peer.io.retire();
        for link in peer.requests.by_rid {
            let Some(entry) = self
                .jobs
                .edit(link.tag)
                .filter(|job| job.client == Some(peer.client.id))
            else {
                observe(Event::Cleanup(Fault::StaleGeneration));
                continue;
            };
            entry.client = None;
            if entry.job.status().output_debt {
                self.report.dropped_outputs = self.report.dropped_outputs.saturating_add(1);
            }
            entry.job.output_lost();
        }
        if let Some((origin, bytes)) = retired {
            let exposure = if bytes == 0 {
                Exposure::Unsent
            } else {
                Exposure::Partial { bytes }
            };
            observe(Event::OutputRetired {
                client: peer.client.clone(),
                job: origin.job.serial,
                rid: origin.rid,
                exposure,
            });
        }
        self.accept.client_closed();
        self.report.closed = self.report.closed.saturating_add(1);
        observe(Event::Closed {
            client: peer.client,
            cause,
        });
    }

    /// Close this exact original app source. Provider mutations remain owned
    /// until their original actual SDK result or physical retirement.
    pub fn close_client(
        &mut self,
        client: &Client,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Error> {
        let slot = client.id.slot;
        if self
            .peers
            .get(slot)
            .is_none_or(|peer| peer.client != *client)
        {
            return Err(Fault::StaleGeneration.into());
        }
        self.close_peer(slot, CloseCause::Shutdown, observe);
        Ok(())
    }

    fn process(&mut self, slot: PackedSlot) -> Result<(), Error> {
        let Peer {
            client,
            requests,
            io,
            ..
        } = self.peers.get_mut(slot).ok_or(Fault::Stale)?;
        let started = io
            .with_frame_input(|input| match Incoming::decode(input)? {
                Incoming::Control(control) => {
                    let index = requests
                        .position(control.request_id())
                        .map_err(|_| Fault::StaleGeneration)?;
                    self.jobs
                        .control(requests.by_rid[index].tag, client.id, control)?;
                    Ok(false)
                }
                Incoming::Start(start) => {
                    if self.shutdown.is_some() {
                        return Err(Fault::Closed);
                    }
                    let rid = start.request_id();
                    let Err(index) = requests.position(rid) else {
                        return Err(Fault::Conflict);
                    };
                    try_reserve_bounded(&mut requests.by_rid, self.limits.per_client, 1)?;
                    let now = self.last_now;
                    let duration = u64::try_from(self.limits.operation_lifetime.as_micros())
                        .map_err(|_| Fault::Overflow)?;
                    let until = now
                        .checked_add(duration)
                        .filter(|n| *n != u64::MAX)
                        .ok_or(Fault::Overflow)?;
                    let hard = Instant::now()
                        .checked_add(self.limits.operation_lifetime)
                        .ok_or(Fault::Overflow)?;
                    let tag = self.jobs.insert(client.id, hard, || {
                        self.factory.start_frame(start, now, until)
                    })?;
                    requests.by_rid.insert(
                        index,
                        Link {
                            rid,
                            tag,
                            prepared: false,
                        },
                    );
                    Ok(true)
                }
            })
            .ok_or(Fault::NotReady)??;
        // Detaching transferable input has already advanced the receive cursor.
        if io.frame().is_some() {
            io.release_frame();
        }
        if started {
            self.report.requests = self.report.requests.saturating_add(1);
        }
        self.peers.settled_input(slot)?;
        Ok(())
    }

    fn queue_output(
        &mut self,
        slot: PackedSlot,
        observe: &mut impl FnMut(Event),
    ) -> Result<bool, Error> {
        let peer = self.peers.get_mut(slot).ok_or(Fault::Stale)?;
        if peer.output.is_some() {
            return Ok(false);
        }
        let Some(tag) = peer.requests.first_output else {
            return Ok(false);
        };
        let entry = self
            .jobs
            .state_mut(tag)
            .filter(|entry| entry.client == Some(peer.client.id))
            .ok_or(Fault::StaleGeneration)?;
        if Instant::now() >= entry.hard {
            if entry.job.status().end.is_none() {
                let entry = self.jobs.edit(tag).ok_or(Fault::StaleGeneration)?;
                entry.job.expire(entry.job.deadline());
            } else {
                self.close_peer(slot, CloseCause::Deadline, observe);
            }
            return Ok(true);
        }
        let rid = entry.job.request_id();
        let link = peer.requests.link_mut(rid, tag)?;
        if !link.prepared {
            return Err(Fault::NotReady.into());
        }
        let sequence = self.next_output.checked_add(1).ok_or(Fault::Overflow)?;
        let origin = Origin {
            client: peer.client.id.serial,
            job: tag,
            sequence,
            rid,
        };
        let token = entry.job.enqueue_output(|frame| {
            peer.io
                .enqueue_owned(frame, origin, Class::Ordinary)
                .map_err(|rejected| Rejected {
                    value: rejected.value.0,
                    reason: rejected.reason,
                })
        })?;
        link.prepared = false;
        peer.requests.track_first_output();
        peer.output = Some(OutputSend { origin, token });
        self.next_output = sequence;
        observe(Event::Queued {
            client: peer.client.clone(),
            rid: origin.rid,
        });
        Ok(true)
    }

    fn write_peer(
        &mut self,
        cx: &mut Context<'_>,
        slot: PackedSlot,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        let peer = self.peers.get_mut(slot).ok_or(Fault::Stale)?;
        let Some(outgoing) = peer.output.as_ref() else {
            return Poll::Pending;
        };
        let progress = match peer.io.poll_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => {
                self.close_peer(slot, CloseCause::Io(error), observe);
                return Poll::Ready(Ok(Progress::Activity));
            }
            Poll::Ready(Ok(progress)) => progress,
        };
        if outgoing.origin != progress.origin || progress.origin.client != peer.client.id.serial {
            return Poll::Ready(Err(Fault::StaleGeneration.into()));
        }
        let entry = if progress.complete {
            self.jobs.edit(progress.origin.job)
        } else {
            self.jobs.state_mut(progress.origin.job)
        }
        .ok_or(Fault::StaleGeneration)?;
        let receipt = entry
            .job
            .output_progress(&outgoing.token, progress.bytes, progress.complete);
        if progress.complete {
            entry.output_until = None;
            peer.output = None;
            self.report.written = self.report.written.saturating_add(1);
            observe(Event::Written {
                client: peer.client.clone(),
                rid: progress.origin.rid,
            });
        }
        receipt?;
        Poll::Ready(Ok(Progress::Activity))
    }

    fn read_peer(
        &mut self,
        cx: &mut Context<'_>,
        slot: PackedSlot,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        let peer = self.peers.get_mut(slot).ok_or(Fault::Stale)?;
        if peer.io.frame().is_some() {
            match self.process(slot) {
                Ok(()) => {}
                Err(Error::Protocol(Fault::Capacity | Fault::WouldBlock | Fault::TooLarge)) => {
                    self.close_peer(slot, CloseCause::Capacity, observe)
                }
                Err(Error::Protocol(error)) => {
                    self.close_peer(slot, CloseCause::Protocol(error), observe)
                }
                Err(error) => return Poll::Ready(Err(error)),
            }
            return Poll::Ready(Ok(Progress::Activity));
        }
        match peer.io.poll_read(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => self.close_peer(slot, CloseCause::Io(error), observe),
            Poll::Ready(Ok(ReadStep::Eof)) => self.close_peer(slot, CloseCause::Eof, observe),
            Poll::Ready(Ok(ReadStep::Progress { complete, .. })) => {
                self.peers
                    .received(slot, complete, self.limits.input_lifetime)?;
            }
        }
        Poll::Ready(Ok(Progress::Activity))
    }

    fn peer(
        &mut self,
        cx: &mut Context<'_>,
        slot: PackedSlot,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        let peer = self.peers.get(slot).ok_or(Fault::Stale)?;
        if self.shutdown.is_some() && peer.requests.is_empty() {
            self.close_peer(slot, CloseCause::Shutdown, observe);
            return Poll::Ready(Ok(Progress::Activity));
        }
        let read_first = peer.read_first;
        match self.queue_output(slot, observe) {
            Ok(true) => return Poll::Ready(Ok(Progress::Activity)),
            Ok(false) => {}
            Err(Error::Protocol(Fault::Capacity | Fault::WouldBlock | Fault::TooLarge)) => {
                self.close_peer(slot, CloseCause::Capacity, observe);
                return Poll::Ready(Ok(Progress::Activity));
            }
            Err(error) => return Poll::Ready(Err(error)),
        }
        for read in [read_first, !read_first] {
            let result = if read {
                self.read_peer(cx, slot, observe)
            } else {
                self.write_peer(cx, slot, observe)
            };
            if result.is_ready() {
                if let Some(peer) = self.peers.get_mut(slot) {
                    peer.read_first = !read;
                }
                return result;
            }
        }
        Poll::Pending
    }

    pub(super) fn poll_peers(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        if self.peers.begin(cx.waker()) {
            while let Some((slot, waker)) = self.peers.next_ready() {
                let result = self.peer(&mut Context::from_waker(&waker), slot, observe);
                if result.is_ready() {
                    self.peers.schedule(slot);
                    return result;
                }
            }
            if self.peers.has_ready() {
                cx.waker().wake_by_ref();
            }
        }
        Poll::Pending
    }

    pub(super) fn accept_peer(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        if self.shutdown.is_some() || !self.accept.ready() || self.peers.is_full() {
            return Poll::Pending;
        }
        for n in 0..listeners.len() {
            let row = (self.listener_cursor + n) % listeners.len();
            match listeners[row].poll_canonical_connection(cx) {
                Poll::Pending => {}
                Poll::Ready(Err(error)) => {
                    observe(Event::Socket(self.accept.failed(error)));
                    self.listener_cursor = (row + 1) % listeners.len();
                    return Poll::Ready(Ok(Progress::Activity));
                }
                Poll::Ready(Ok(accepted)) => {
                    self.listener_cursor = (row + 1) % listeners.len();
                    self.admit(accepted, observe)?;
                    return Poll::Ready(Ok(Progress::Activity));
                }
            }
        }
        Poll::Pending
    }
}
