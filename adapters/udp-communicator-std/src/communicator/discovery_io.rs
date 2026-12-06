//! Optional LAN discovery ownership, per-interface retries and original sends.
use super::*;
use crate::discovery::{Membership, Operation, Pending, Row};

/// Prepared complete interface replacement, exclusively bound to the original
/// discovery state and sockets. Dropping it leaves rows, retry targets, pending
/// announcements and memberships unchanged. Preparation performs no native I/O.
#[must_use = "Commit after all dependent snapshot projections are prepared, or drop to retain the original snapshot"]
pub struct InterfaceUpdate<'communicator> {
    state: &'communicator mut discovery::State,
    sockets: &'communicator mut [DatagramSocket],
    endpoints: &'communicator mut Endpoints,
    rows: Vec<Row>,
}
impl std::fmt::Debug for InterfaceUpdate<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InterfaceUpdate")
            .field("interfaces", &self.rows.len())
            .finish_non_exhaustive()
    }
}
impl InterfaceUpdate<'_> {
    /// Install the prepared rows and revoke only retained announcements whose
    /// original interface is absent. No allocation, syscall, clock sample or
    /// fallible work follows this commit. Membership retirement remains polled.
    pub fn commit(self) {
        let Self {
            state,
            sockets,
            endpoints,
            rows,
        } = self;
        if rows.len() != state.rows.len()
            || !state
                .rows
                .iter()
                .all(|old| rows.iter().any(|new| old.interface == new.interface))
        {
            state
                .validations
                .revoke(|lease| endpoints.retire_lease(lease));
        }
        state.rows = rows;
        state.cursor = 0;
        for (socket, owner) in sockets.iter_mut().enumerate() {
            let Some(pending) = state.pending[socket] else {
                continue;
            };
            if state
                .rows
                .iter()
                .any(|row| row.interface == pending.interface)
            {
                continue;
            }
            owner.cancel_discovery();
            state.pending[socket] = None;
            state.failures[socket] = Some((
                Operation::Send {
                    interface: pending.interface,
                    target: pending.target,
                },
                Error::StaleGeneration.into(),
            ));
        }
    }
}

/// One original discovery request given to the TRANSPORT application owner.
/// Complete it only after that owner's full local write, or retire it on loss.
/// The token is neither proof of remote validation nor queue authentication.
#[derive(Debug)]
#[must_use = "Retain this token until its original full write or source retirement"]
pub struct DiscoveryValidation {
    owner: Arc<()>,
    serial: u64,
    hint: Discovered,
    expires_at: u64,
}
impl DiscoveryValidation {
    /// CLI/IPC facts for constructing the original application validation.
    pub const fn hint(&self) -> Discovered {
        self.hint
    }

    /// Original local deadline in the communicator's monotonic microseconds.
    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

fn retry_at(state: &discovery::State, now: u64) -> Result<u64, Error> {
    now.checked_add(state.configuration.interval_us)
        .filter(|value| *value != u64::MAX)
        .ok_or(Error::Overflow)
}
fn isolated(error: &SocketError) -> bool {
    match error {
        SocketError::Core(Error::Deadline) => true,
        SocketError::Io(error) => {
            #[cfg(unix)]
            if matches!(error.raw_os_error(), Some(libc::ENODEV | libc::ENXIO)) {
                return true;
            }
            gnunet_native::network::isolated_datagram_send_error(error)
        }
        _ => false,
    }
}
// Linux reports EADDRNOTAVAIL only after searching this socket's complete
// IPv6 group/index list and finding no matching membership. Other backends
// retain failed leave debt until a successful leave or original socket close.
fn membership_absent(error: &SocketError) -> bool {
    #[cfg(target_os = "linux")]
    {
        matches!(error, SocketError::Io(error) if error.raw_os_error() == Some(libc::EADDRNOTAVAIL))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _original = error;
        false
    }
}
fn failed(socket: usize, operation: Operation, error: SocketError) -> Activity {
    Activity::DiscoveryFailed {
        socket,
        operation,
        error,
    }
}

impl<'id> Communicator<'id> {
    /// Enable actual LAN presence on these original sockets. Requires a
    /// time-enabled Tokio IO runtime, as does the normal standard PROGRAM.
    /// Caller supplies complete native interface snapshots separately. Current
    /// native source-selection support covers Linux, macOS, FreeBSD and Windows.
    pub fn enable_discovery(
        &mut self,
        configuration: discovery::Configuration,
    ) -> Result<(), Error> {
        if self.closing || self.closed {
            return Err(Error::Closed);
        }
        if self.discovery.is_some() {
            return Err(Error::Conflict);
        }
        self.discovery = Some(discovery::State::new(
            configuration,
            self.endpoints.limit(),
        )?);
        Ok(())
    }
    /// Replace only after an actual complete successful native interface scan.
    /// A failed/incomplete scan must retain the previous snapshot. No IO, key
    /// use or new clock sample occurs here; actual membership/send is polled.
    pub fn update_interfaces(&mut self, interfaces: &[discovery::Interface]) -> Result<(), Error> {
        self.prepare_interfaces(interfaces)?.commit();
        Ok(())
    }
    /// Reserve and validate a complete replacement before any dependent address
    /// publication state is changed. The exclusive guard makes commit infallible.
    pub fn prepare_interfaces(
        &mut self,
        interfaces: &[discovery::Interface],
    ) -> Result<InterfaceUpdate<'_>, Error> {
        if self.closing || self.closed {
            return Err(Error::Closed);
        }
        let rows = self
            .discovery
            .as_ref()
            .ok_or(Error::NotReady)?
            .prepare(interfaces, self.last_clock)?;
        let state = self.discovery.as_mut().ok_or(Error::NotReady)?;
        Ok(InterfaceUpdate {
            state,
            sockets: self.sockets.defaults_mut(),
            endpoints: &mut self.endpoints,
            rows,
        })
    }
    /// Select one pending hint for the original TRANSPORT application source.
    /// Poll that source until its matching full write or retirement; further
    /// calls do not replace an unexpired selected hint.
    pub fn begin_discovery_validation(
        &mut self,
        now: u64,
    ) -> Result<Option<DiscoveryValidation>, Error> {
        if now < self.last_clock {
            return Err(Error::TimeUncertain);
        }
        if !self.transport_ready() {
            return Ok(None);
        }
        let Some(state) = &mut self.discovery else {
            return Ok(None);
        };
        Ok(state
            .validations
            .begin(now)?
            .map(|(serial, hint, expires_at)| DiscoveryValidation {
                owner: self.publication_owner.clone(),
                serial,
                hint,
                expires_at,
            }))
    }
    /// Whether the original application request still belongs to this source.
    /// The caller separately enforces the token's original time deadline.
    pub fn discovery_validation_current(&self, request: &DiscoveryValidation) -> bool {
        self.transport_ready()
            && Arc::ptr_eq(&request.owner, &self.publication_owner)
            && self
                .discovery
                .as_ref()
                .is_some_and(|state| state.validations.is_current(request.serial))
    }
    /// Record the matching application frame's full local write. A stale,
    /// expired or foreign token never creates a dial candidate.
    pub fn complete_discovery_validation(&mut self, request: DiscoveryValidation, now: u64) {
        if now >= self.last_clock
            && self.discovery_validation_current(&request)
            && let Some(state) = &mut self.discovery
        {
            state.validations.written(request.serial, now, |lease| {
                self.endpoints.retire_lease(lease);
            });
        }
    }
    /// Revoke original discovery authority on application source loss or
    /// native interface invalidation. Provisional queues become unavailable
    /// immediately; normal MQ maintenance withdraws their original QIDs.
    pub fn retire_discovery_routes(&mut self) {
        if let Some(state) = &mut self.discovery {
            state
                .validations
                .revoke(|lease| self.endpoints.retire_lease(lease));
        }
    }
    /// Check/register only original discovery-send native deadlines. Call this
    /// before awaiting/reading a canonical clock; it performs no socket syscall,
    /// clock request, signature, encryption or application validation.
    pub fn poll_native_guard(&mut self, cx: &mut Context<'_>) -> Option<Failure> {
        if self.closing || self.closed {
            return None;
        }
        if let Some(failure) = self.burst_native_guard(cx) {
            return Some(failure);
        }
        for (index, socket) in self.sockets.defaults_mut().iter_mut().enumerate() {
            if let Err(error) = socket.poll_discovery_guard(cx) {
                socket.cancel_discovery();
                let Some(state) = self.discovery.as_mut() else {
                    return Some(Error::Stale.into());
                };
                let Some(pending) = state.pending[index].take() else {
                    return Some(Error::Stale.into());
                };
                if !isolated(&error) {
                    return Some(error.into());
                }
                state.failures[index] = Some((
                    Operation::Send {
                        interface: pending.interface,
                        target: pending.target,
                    },
                    error,
                ));
            }
        }
        None
    }
    pub(super) fn discovery_step(
        &mut self,
        cx: &mut Context<'_>,
        identity: &Identity,
        now: u64,
    ) -> Result<Option<Activity>, Failure> {
        let Some(state) = self.discovery.as_mut() else {
            return Ok(None);
        };
        let sockets = self.sockets.defaults_mut();
        for (index, socket) in sockets.iter_mut().enumerate() {
            if let Some((operation, error)) = state.failures[index].take() {
                return Ok(Some(failed(index, operation, error)));
            }
            let Some(pending) = state.pending[index] else {
                continue;
            };
            match socket.poll_discovery_send(cx) {
                Poll::Pending => {}
                Poll::Ready(Err(error)) => {
                    socket.cancel_discovery();
                    state.pending[index] = None;
                    if isolated(&error) {
                        return Ok(Some(failed(
                            index,
                            Operation::Send {
                                interface: pending.interface,
                                target: pending.target,
                            },
                            error,
                        )));
                    }
                    return Err(error.into());
                }
                Poll::Ready(Ok(sent)) => {
                    state.pending[index] = None;
                    if sent.operation != pending.operation
                        || sent.target != pending.target
                        || sent.bytes != 96
                    {
                        return Err(Error::Stale.into());
                    }
                    return Ok(Some(Activity::DiscoverySent {
                        target: pending.target,
                    }));
                }
            }
        }
        let v6 = sockets
            .iter()
            .position(|socket| socket.family() == IpFamily::V6);
        if let Some(socket) = v6 {
            if let Some(at) = state.memberships.iter().position(|membership| {
                now >= membership.retry
                    && !state.rows.iter().any(|row| {
                        row.interface.source.is_ipv6() && row.interface.index == membership.index
                    })
            }) {
                let index = state.memberships[at].index;
                let retry = retry_at(state, now)?;
                match sockets[socket].leave_discovery(&discovery::IPV6_GROUP, index) {
                    Ok(()) => {
                        state.memberships.swap_remove(at);
                        return Ok(Some(Activity::Discovery));
                    }
                    Err(error) if isolated(&error) => {
                        if membership_absent(&error) {
                            state.memberships.swap_remove(at);
                        } else {
                            state.memberships[at].retry = retry;
                        }
                        return Ok(Some(failed(
                            socket,
                            Operation::Leave { interface: index },
                            error,
                        )));
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            if let Some(index) = state
                .rows
                .iter()
                .filter(|row| row.interface.source.is_ipv6() && now >= row.join_due)
                .map(|row| row.interface.index)
                .find(|index| {
                    !state
                        .memberships
                        .iter()
                        .any(|membership| membership.index == *index)
                })
            {
                let retry = retry_at(state, now)?;
                // An unresolved old leave cannot grow the membership table.
                // Defer only this optional join; encrypted queues keep working.
                let result = if state.memberships.len() == state.configuration.interfaces {
                    Err(Error::Capacity.into())
                } else {
                    sockets[socket].join_discovery(&discovery::IPV6_GROUP, index)
                };
                match result {
                    Ok(()) => {
                        state.memberships.push(Membership { index, retry: now });
                        return Ok(Some(Activity::Discovery));
                    }
                    Err(error)
                        if isolated(&error)
                            || matches!(error, SocketError::Core(Error::Capacity)) =>
                    {
                        for row in &mut state.rows {
                            if row.interface.source.is_ipv6() && row.interface.index == index {
                                row.join_due = retry;
                            }
                        }
                        return Ok(Some(failed(
                            socket,
                            Operation::Join { interface: index },
                            error,
                        )));
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
        for offset in 0..state.rows.len() {
            let index = (state.cursor + offset) % state.rows.len();
            if now < state.rows[index].due {
                continue;
            }
            let interface = state.rows[index].interface;
            let Some(socket) = sockets
                .iter()
                .position(|socket| socket.family().matches_native(interface.source))
            else {
                continue;
            };
            if sockets[socket].has_pending_send() {
                continue;
            }
            let hard = Instant::now()
                .checked_add(state.configuration.send_lifetime)
                .ok_or(Error::Overflow)?;
            let due = retry_at(state, now)?;
            let operation = state.sequence.checked_add(1).ok_or(Error::Overflow)?;
            let target = interface.target(sockets[socket].local_address().port())?;
            let packet = state.packet(index, identity)?;
            // Check the original native budget again after synchronous signing.
            let result = sockets[socket].queue_discovery(
                interface.source,
                interface.index,
                target,
                operation,
                packet,
                hard,
            );
            state.rows[index].due = due;
            state.cursor = (index + 1) % state.rows.len();
            match result {
                Ok(()) => {
                    state.sequence = operation;
                    state.pending[socket] = Some(Pending {
                        operation,
                        interface,
                        target,
                    });
                    return Ok(Some(Activity::Discovery));
                }
                Err(error) if isolated(&error) => {
                    return Ok(Some(failed(
                        socket,
                        Operation::Send { interface, target },
                        error,
                    )));
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn optional_discovery_keeps_owner_and_resource_failures_terminal() {
        for error in [
            Error::Closed,
            Error::Stale,
            Error::Capacity,
            Error::WouldBlock,
        ] {
            assert!(!isolated(&error.into()));
        }
        for kind in [
            io::ErrorKind::OutOfMemory,
            io::ErrorKind::NotConnected,
            io::ErrorKind::WriteZero,
        ] {
            assert!(!isolated(&io::Error::from(kind).into()));
        }
        assert!(isolated(&Error::Deadline.into()));
        assert!(isolated(
            &io::Error::from(io::ErrorKind::AddrNotAvailable).into()
        ));
    }
}
