//! NAT registration lifetime and publication of its addresses to TRANSPORT.
use super::*;
use crate::Profile;
use gnunet_service_runtime::network::{IpFamily, validate_portable_unicast};

#[cfg(all(test, feature = "fresh-tls"))]
mod tests;

/// The ordered, nonempty subset of actual bindings that NAT can publish.
pub(super) struct RegistrationBindings {
    addresses: Box<[SocketAddr]>,
}

impl RegistrationBindings {
    pub(super) fn new(local: &[SocketAddr]) -> Result<Option<Self>, Protocol> {
        let portable = local
            .iter()
            .copied()
            .filter(|address| address.port() != 0 && validate_portable_unicast(*address).is_ok());
        let count = portable.clone().count();
        if count == 0 {
            return Ok(None);
        }
        let mut addresses = Vec::new();
        addresses
            .try_reserve_exact(count)
            .map_err(|_| Protocol::Capacity)?;
        addresses.extend(portable);
        Ok(Some(Self {
            addresses: addresses.into_boxed_slice(),
        }))
    }

    fn accepts(&self, endpoint: PortableEndpoint) -> bool {
        // The ABI carries no originating bind identity. A mapped port can
        // differ from every local port; the registered native family suffices.
        let family = IpFamily::from(endpoint.address());
        self.addresses
            .iter()
            .any(|&local| IpFamily::from(local) == family)
    }
}

/// Each physical NAT MQ registers the same bindings and obtains its own IDs.
struct Intent<'id> {
    instance: &'id nat::Instance,
    service: Nat,
    profile: Profile,
    bindings: RegistrationBindings,
    io_slice: usize,
    send_window: u64,
    until: u64,
}

impl<'id> Intent<'id> {
    fn open(&self, utc: u64) -> Result<nat::Registration<'id>, Fault> {
        let mut address = [0; Bindings::MAX_LISTENERS * natwire::SOCKADDR_V6_BYTES];
        let mut writer = natwire::AddressWriter::new(&mut address, self.service.profiles.request);
        for &address in &self.bindings.addresses {
            writer.push(address.into())?;
        }
        Ok(nat::Registration::new(
            self.instance,
            self.service.source.duplicate()?,
            nat::RegistrationRequest {
                flags: natwire::ADDRESSES | natwire::REVERSAL,
                protocol: 17,
                addresses: writer.addresses(),
                section: crate::profile::section(self.profile),
            },
            self.service.profiles,
            nat::Deadlines {
                send_until: utc.saturating_add(self.send_window).min(self.until),
                first_input_until: None,
                until: self.until,
            },
            nat::Limits {
                addresses: self.service.addresses,
                io_slice_bytes: self.io_slice,
                ..nat::Limits::default()
            },
        )?)
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "Only one registration is owned; its normal poll path needs no extra allocation"
)]
enum Phase<'id> {
    Active(nat::Registration<'id>),
    Withdrawing,
    Waiting(Instant),
}

pub(super) struct Observer<'id> {
    intent: Intent<'id>,
    phase: Phase<'id>,
    backoff: Duration,
}

impl<'id> Observer<'id> {
    pub(super) fn new(
        instance: &'id nat::Instance,
        mut service: Nat,
        profile: Profile,
        bindings: RegistrationBindings,
        limits: Limits,
        utc: u64,
        until: u64,
    ) -> Result<Self, Fault> {
        service.source = service.source.fixed_endpoint()?;
        let intent = Intent {
            instance,
            service,
            profile,
            bindings,
            io_slice: limits.io_slice,
            send_window: micros(limits.startup)?,
            until,
        };
        let phase = Phase::Active(intent.open(utc)?);
        Ok(Self {
            intent,
            phase,
            backoff: Duration::ZERO,
        })
    }

    pub(super) fn active(&self) -> Option<&nat::Registration<'id>> {
        match &self.phase {
            Phase::Active(registration) => Some(registration),
            _ => None,
        }
    }

    pub(super) fn close(self) -> Option<nat::End<'id>> {
        match self.phase {
            Phase::Active(mut registration) => registration.close(),
            _ => None,
        }
    }

    pub(super) fn retry_at(&self) -> Option<Instant> {
        match self.phase {
            Phase::Waiting(at) => Some(at),
            _ => None,
        }
    }
}

// GNUNET_TIME_STD_BACKOFF is applied after withdrawing the old callback set.
fn next_backoff(previous: Duration) -> Duration {
    (previous.max(Duration::from_millis(1)) * 2).min(Duration::from_secs(15 * 60))
}

fn retryable(cause: &nat::Cause) -> bool {
    match cause {
        nat::Cause::Eof | nat::Cause::WriteDeadline | nat::Cause::InputDeadline => true,
        nat::Cause::Io(error) | nat::Cause::Ports(gnunet_client_host::ConnectError::Io(error)) => {
            gnunet_client_host::is_stream_loss(error)
        }
        _ => false,
    }
}

/// Unpublished claims have no TRANSPORT debt. Keep a published ID until the
/// withdrawal has a place in the same FIFO as its original advertisement.
fn withdraw(ipc: &mut Ipc, wire: u32, hard: Instant) -> Result<bool, Fault> {
    if wire != 0 {
        let request = Request::DeleteAddress(wire);
        if !ipc.room_request(request)? {
            return Ok(false);
        }
        ipc.enqueue(request, ipc::Role::Address, hard)?;
    }
    Ok(true)
}

impl<'id> Runtime<'id, '_, '_, '_, '_> {
    pub(super) fn poll_nat(
        &mut self,
        cx: &mut Context<'_>,
        utc: u64,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Fault> {
        let Some(observer) = self.nat.as_mut() else {
            return Ok(false);
        };
        let nat = match &mut observer.phase {
            Phase::Active(registration) => registration,
            Phase::Withdrawing => {
                if let Some(old) = self.advertisements.last() {
                    if !withdraw(&mut self.ipc, old.wire, self.hard)? {
                        return Ok(false);
                    }
                    self.advertisements.pop();
                } else {
                    observer.backoff = next_backoff(observer.backoff);
                    let next = Instant::now()
                        .checked_add(observer.backoff)
                        .ok_or(Protocol::Overflow)?;
                    observer.phase = Phase::Waiting(next.min(self.hard));
                }
                return Ok(true);
            }
            Phase::Waiting(at) => {
                if Instant::now() < *at {
                    return Ok(false);
                }
                observer.phase = Phase::Active(observer.intent.open(utc)?);
                return Ok(true);
            }
        };
        match nat.poll(cx, None) {
            Poll::Ready(Ok(nat::Progress::Ended(end))) => {
                let recover = retryable(&end.source.cause);
                observe(Event::NatEnded(end));
                if !recover {
                    return Err(Fault::NatLost);
                }
                observer.phase = Phase::Withdrawing;
                return Ok(true);
            }
            Poll::Ready(Ok(nat::Progress::Closed)) => return Err(Fault::NatLost),
            Poll::Ready(Ok(nat::Progress::Retry(error, _))) => {
                observe(Event::Rejected(Fault::Io(error)));
                return Ok(true);
            }
            Poll::Ready(Err(error)) => return Err(error.into()),
            Poll::Ready(Ok(nat::Progress::Notification { .. })) | Poll::Pending => {}
            Poll::Ready(Ok(_)) => return Ok(true),
        }
        // Registration reports each notification once and retains it until release.
        // TRANSPORT can fill up after the address was published but before its removal.
        let Some(notification) = nat.notification()? else {
            return Ok(false);
        };
        match notification.response {
            natwire::Response::AddressChange {
                add_remove,
                class: _,
                address,
            } => {
                let id = notification.address_id.ok_or(Protocol::Malformed)?;
                if add_remove == 1 {
                    if self.advertisements.iter().any(|a| a.id == id) {
                        return Err(Protocol::Conflict.into());
                    }
                    if self.advertisements.len() == self.advert_cap {
                        return Err(Protocol::Capacity.into());
                    }
                    let endpoint = address
                        .address()
                        .socket_addr()
                        .ok_or(Protocol::Unsupported)
                        .and_then(PortableEndpoint::new)
                        .and_then(|endpoint| {
                            observer
                                .intent
                                .bindings
                                .accepts(endpoint)
                                .then_some(endpoint)
                                .ok_or(Protocol::Unsupported)
                        });
                    // Keep the original NAT id for its eventual removal,
                    // including addresses this socket cannot advertise.
                    let endpoint = match endpoint {
                        Ok(endpoint) => Some(endpoint),
                        Err(reason) => {
                            observe(Event::Rejected(reason.into()));
                            None
                        }
                    };
                    self.advertisements.push(Advert {
                        id,
                        endpoint,
                        wire: 0,
                        written: false,
                    });
                } else {
                    let i = self
                        .advertisements
                        .iter()
                        .position(|a| a.id == id)
                        .ok_or(Protocol::Stale)?;
                    if !withdraw(&mut self.ipc, self.advertisements[i].wire, self.hard)? {
                        return Ok(false);
                    }
                    self.advertisements.swap_remove(i);
                }
            }
            natwire::Response::Reverse { .. } => observe(Event::ReversalUnsupported),
        }
        nat.release_notification()?;
        Ok(true)
    }
}
