//! Live sockets, request cursors and clock waiters owned by one NAT test.
use super::{
    AddressId, End, EndpointSource, Epoch, Failure, Limits, Observation, Outcome, Progress,
    Transport, submissions::Targets,
};
use gnunet_nat_client_host::{
    self as client, End as NatEnd, Progress as NatProgress, Registration,
};
use gnunet_native::network::isolated_datagram_receive_error;
use gnunet_service_runtime::clock::DeadlineGuard;
use gnunet_types::Error as Fault;
use gnunet_wire::official::nat::{self, Address};
use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, ReadBuf},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{Instant, Sleep},
};
#[derive(Clone, Copy)]
enum Turn {
    Registration,
    Receive,
    Submit,
}
impl Turn {
    const fn next(self) -> Self {
        match self {
            Self::Registration => Self::Submit,
            Self::Submit => Self::Receive,
            Self::Receive => Self::Registration,
        }
    }
}
struct Incoming {
    stream: TcpStream,
    peer: SocketAddr,
    bytes: [u8; 2],
    used: usize,
    until: Instant,
}
pub(super) enum Listener {
    Tcp(TcpListener),
    Udp(UdpSocket),
}
// This owner is taken on every terminal path, including explicit cancellation.
// Retaining the public result or Test never retains its clock subscription.
pub(super) struct Running<'id> {
    server: EndpointSource,
    deadline: DeadlineGuard,
    transport: Transport,
    listener: Listener,
    targets: Targets<'id>,
    incoming: Vec<Incoming>,
    limits: Limits,
    network_events: usize,
    wait: Pin<Box<Sleep>>,
    turn: Turn,
    yield_due: bool,
}
impl<'id> Running<'id> {
    pub(super) fn validate(limits: Limits) -> Result<(), Fault> {
        if limits.targets == 0
            || limits.targets > Targets::LIMIT
            || limits.incoming == 0
            || limits.network_events == 0
            || limits.incoming_lifetime.is_zero()
        {
            return Err(Fault::InvalidInput);
        }
        gnunet_resources::validate_array_capacity::<Incoming>(limits.incoming)
    }
    pub(super) fn new(
        server: EndpointSource,
        deadline: DeadlineGuard,
        transport: Transport,
        listener: Listener,
        seed: u16,
        limits: Limits,
    ) -> Self {
        let wait = Box::pin(tokio::time::sleep_until(deadline.bounds().hard()));
        Self {
            server,
            deadline,
            transport,
            listener,
            targets: Targets::new(seed, limits.targets),
            incoming: Vec::new(),
            limits,
            network_events: 0,
            wait,
            turn: Turn::Registration,
            yield_due: false,
        }
    }
    fn add(
        &mut self,
        bound_port: u16,
        address: AddressId<'id>,
        epoch: Epoch<'id>,
        ip: [u8; 4],
        port: u16,
    ) -> Result<Progress<'id>, Failure> {
        self.deadline.check()?;
        let port = if matches!(self.transport, Transport::Reversal { .. }) {
            0
        } else if port == 0 {
            bound_port
        } else {
            port
        };
        Ok(self.targets.add(
            address,
            epoch,
            &self.server,
            nat::TestRequest {
                destination: ip,
                port,
                data: [0; 2],
                is_tcp: i32::from(self.transport.protocol() == crate::PortProtocol::Tcp),
            },
        )?)
    }

    fn matched(
        &self,
        registration: &Registration<'id>,
        challenge: [u8; 2],
        remote: SocketAddr,
    ) -> Option<Observation<'id>> {
        let target = self.targets.matched(challenge)?;
        // Target retirement follows registration notifications on this owner.
        registration.is_current(target.epoch).then(|| Observation {
            session: registration.session(),
            epoch: target.epoch,
            address: target.address,
            target: target.target,
            transport: self.transport,
            remote,
        })
    }

    pub(super) fn finish(
        &mut self,
        outcome: Outcome<'id>,
        registration: Option<NatEnd<'id>>,
    ) -> End<'id> {
        End {
            outcome,
            registration,
            targets: self.targets.finish(),
        }
    }
    fn native(&mut self, cx: &mut Context<'_>, until: Option<Instant>) -> Result<(), Failure> {
        let now = Instant::now();
        let bounds = self.deadline.bounds();
        bounds.check_native()?;
        let hard = bounds.hard();
        let mut due = until.filter(|until| *until < hard);
        self.incoming.retain(|r| {
            if now >= r.until {
                return false;
            }
            due = Some(due.map_or(r.until, |due| due.min(r.until)));
            true
        });
        if let Some(due) = due {
            if self.wait.deadline() != due {
                self.wait.as_mut().reset(due);
            }
            let _alarm = self.wait.as_mut().poll(cx);
        }
        Ok(())
    }
    fn nat(
        &mut self,
        registration: &mut Registration<'id>,
        bound_port: u16,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Progress<'id>, Failure>> {
        match registration.poll(cx, None) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e.into())),
            Poll::Ready(Ok(NatProgress::Ended(end))) => {
                let outcome = if matches!(
                    &end.source.cause,
                    client::Cause::Deadline
                        | client::Cause::WriteDeadline
                        | client::Cause::FirstInputDeadline
                ) {
                    Outcome::Timeout
                } else {
                    Outcome::Failed("original NAT registration source ended; actual cause retained in terminal owner".into())
                };
                let mut finished = self.finish(outcome, Some(end));
                for target in &mut finished.targets {
                    target.retired = true;
                }
                Poll::Ready(Ok(Progress::Ended(finished)))
            }
            Poll::Ready(Ok(NatProgress::Notification { epoch, .. })) => {
                enum Change<'id> {
                    Add(AddressId<'id>, [u8; 4], u16),
                    Remove(AddressId<'id>),
                    Reverse([u8; 4], u16),
                    None,
                }
                let change = {
                    let notice = registration.notification()?.ok_or(Fault::Stale)?;
                    if notice.epoch != epoch || notice.session != registration.session() {
                        return Poll::Ready(Err(Fault::StaleGeneration.into()));
                    }
                    match notice.response {
                        nat::Response::AddressChange {
                            add_remove: 1,
                            address,
                            ..
                        } => match (notice.address_id, address.address()) {
                            (Some(id), Address::V4 { ip, port }) => Change::Add(id, ip, port),
                            _ => Change::None,
                        },
                        nat::Response::AddressChange { .. } => {
                            notice.address_id.map_or(Change::None, Change::Remove)
                        }
                        nat::Response::Reverse { remote } => match remote.address() {
                            Address::V4 { ip, port } => Change::Reverse(ip, port),
                            _ => Change::None,
                        },
                    }
                };
                registration.release_notification()?;
                match change {
                    Change::Add(id, ip, port) => {
                        return Poll::Ready(self.add(bound_port, id, epoch, ip, port));
                    }
                    Change::Remove(id) => self.targets.retire(id, epoch),
                    Change::Reverse(ip, port) => {
                        if matches!(self.transport, Transport::Reversal { .. })
                            && let Some(o) = self.matched(
                                registration,
                                port.to_be_bytes(),
                                SocketAddr::from((ip, port)),
                            )
                        {
                            return Poll::Ready(Ok(Progress::Ended(
                                self.finish(Outcome::Received(o), registration.close()),
                            )));
                        }
                    }
                    Change::None => {}
                }
                Poll::Ready(Ok(Progress::Activity))
            }
            Poll::Ready(Ok(NatProgress::Closed)) => Poll::Ready(Err(Fault::Closed.into())),
            Poll::Ready(Ok(_)) => Poll::Ready(Ok(Progress::Activity)),
        }
    }
    fn record_network_event(&mut self) -> Result<(), Fault> {
        if self.network_events >= self.limits.network_events {
            return Err(Fault::Capacity);
        }
        self.network_events += 1;
        Ok(())
    }

    fn receive(
        &mut self,
        registration: &mut Registration<'id>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Progress<'id>, Failure>> {
        if matches!(self.transport, Transport::Reversal { .. }) {
            return Poll::Pending;
        }
        if let Listener::Udp(socket) = &self.listener {
            let mut bytes = [0; 3];
            let mut buf = ReadBuf::new(&mut bytes);
            match socket.poll_recv_from(cx, &mut buf) {
                Poll::Pending => {}
                Poll::Ready(Err(error)) if isolated_datagram_receive_error(&error) => {
                    self.record_network_event()?;
                    return Poll::Ready(Ok(Progress::Activity));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Ready(Ok(peer)) => {
                    self.record_network_event()?;
                    if buf.filled().len() == 2
                        && let Some(o) =
                            self.matched(registration, [buf.filled()[0], buf.filled()[1]], peer)
                    {
                        let end = self.finish(Outcome::Received(o), registration.close());
                        return Poll::Ready(Ok(Progress::Ended(end)));
                    }
                    return Poll::Ready(Ok(Progress::Activity));
                }
            }
        }
        for i in 0..self.incoming.len() {
            let r = &mut self.incoming[i];
            let mut buf = ReadBuf::new(&mut r.bytes[r.used..]);
            match Pin::new(&mut r.stream).poll_read(cx, &mut buf) {
                Poll::Pending => {}
                Poll::Ready(Err(_)) => {
                    self.incoming.swap_remove(i);
                    return Poll::Ready(Ok(Progress::Activity));
                }
                Poll::Ready(Ok(())) => {
                    let n = buf.filled().len();
                    if n == 0 {
                        self.incoming.swap_remove(i);
                        return Poll::Ready(Ok(Progress::Activity));
                    }
                    r.used += n;
                    if r.used == 2 {
                        let r = self.incoming.swap_remove(i);
                        if let Some(o) = self.matched(registration, r.bytes, r.peer) {
                            let end = self.finish(Outcome::Received(o), registration.close());
                            return Poll::Ready(Ok(Progress::Ended(end)));
                        }
                    }
                    return Poll::Ready(Ok(Progress::Activity));
                }
            }
        }
        if self.incoming.len() < self.limits.incoming
            && let Listener::Tcp(listener) = &self.listener
        {
            match listener.poll_accept(cx) {
                Poll::Pending => {}
                Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {
                    return Poll::Ready(Ok(Progress::Activity));
                }
                Poll::Ready(Err(error))
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    self.record_network_event()?;
                    return Poll::Ready(Ok(Progress::Activity));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Ready(Ok((stream, peer))) => {
                    self.record_network_event()?;
                    gnunet_resources::try_reserve_bounded(
                        &mut self.incoming,
                        self.limits.incoming,
                        1,
                    )?;
                    let until = Instant::now()
                        .checked_add(self.limits.incoming_lifetime)
                        .ok_or(Fault::Overflow)?
                        .min(self.deadline.bounds().hard());
                    self.incoming.push(Incoming {
                        stream,
                        peer,
                        bytes: [0; 2],
                        used: 0,
                        until,
                    });
                    return Poll::Ready(Ok(Progress::Activity));
                }
            }
        }
        Poll::Pending
    }
    pub(super) fn poll(
        &mut self,
        registration: &mut Registration<'id>,
        bound_port: u16,
        cx: &mut Context<'_>,
        until: Option<Instant>,
    ) -> Poll<Result<Progress<'id>, Failure>> {
        if self.yield_due {
            self.yield_due = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.native(cx, until)?;
        if until.is_some_and(|t| Instant::now() >= t) {
            return Poll::Ready(Ok(Progress::WaitDeadline));
        }
        std::task::ready!(self.deadline.poll(cx))?;
        if until.is_some_and(|t| Instant::now() >= t) {
            return Poll::Ready(Ok(Progress::WaitDeadline));
        }
        let mut turn = self.turn;
        for _ in 0..3 {
            let step = match turn {
                Turn::Registration => self.nat(registration, bound_port, cx),
                Turn::Receive => self.receive(registration, cx),
                Turn::Submit => self.targets.poll(cx).map(Ok),
            };
            turn = turn.next();
            if let Poll::Ready(result) = step {
                self.turn = turn;
                self.yield_due = matches!(
                    result,
                    Ok(Progress::Activity
                        | Progress::RequestWritten { .. }
                        | Progress::TargetFailed { .. })
                );
                return Poll::Ready(result);
            }
        }
        Poll::Pending
    }
}
