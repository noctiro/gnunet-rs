//! Actual interface snapshots feed the communicator's numeric classification port.
use gnunet_native::interfaces::{self, InterfaceAddress};
use gnunet_service_runtime::{
    network::{InterfaceRefresh, InterfaceRefreshResult, PortableEndpoint, ip_network},
    network_change::NetworkChanges,
};
use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};

const PERIODIC_SCAN: Duration = Duration::from_secs(300);
// Allow one scheduled retry without treating old interface rows as current forever.
const SNAPSHOT_LIFETIME: Duration = PERIODIC_SCAN.saturating_mul(2);
const MAX_DISCOVERY_INTERFACES: usize = 64;

struct Capture {
    rows: Vec<InterfaceAddress>,
    fresh_until: Instant,
}

pub(super) struct Snapshot<'bound> {
    capture: Capture,
    bound: &'bound [SocketAddr],
    discovery: Option<Vec<gnunet_udp_communicator_host::discovery::Interface>>,
}
impl<'bound> Snapshot<'bound> {
    fn capture(bound: &'bound [SocketAddr], discovery: bool) -> io::Result<Self> {
        let started_at = Instant::now();
        let rows = interfaces::snapshot(Default::default())?;
        Self::from_rows(bound, discovery, started_at, rows)
    }

    fn from_rows(
        bound: &'bound [SocketAddr],
        discovery: bool,
        started_at: Instant,
        rows: Vec<InterfaceAddress>,
    ) -> io::Result<Self> {
        let fresh_until = started_at
            .checked_add(SNAPSHOT_LIFETIME)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut snapshot = Self {
            capture: Capture { rows, fresh_until },
            bound,
            discovery: None,
        };
        if discovery {
            snapshot.discovery = Some(snapshot.discovery_interfaces()?);
        }
        Ok(snapshot)
    }
    fn classify(&self, address: SocketAddr) -> u32 {
        ip_network(Some(&self.capture.rows), address).value()
    }
    /// Prepare both consumers before committing either one. The guards retain
    /// the original owners, and their commits perform no fallible work or I/O.
    fn install(
        self,
        addresses: &mut crate::addresses::Addresses<'_>,
        comm: &mut gnunet_udp_communicator_host::communicator::Communicator<'_>,
    ) -> Result<Capture, crate::Cause> {
        let addresses = addresses
            .prepare_interfaces(self.advertised_addresses(), &mut |address| {
                Ok(self.classify(address))
            })?;
        let discovery = self
            .discovery
            .as_ref()
            .map(|rows| comm.prepare_interfaces(rows))
            .transpose()?;
        if Instant::now() >= self.capture.fresh_until {
            return Err(gnunet_types::Error::Deadline.into());
        }
        addresses.commit();
        if let Some(discovery) = discovery {
            discovery.commit();
        }
        Ok(self.capture)
    }
}

pub(super) struct Scanner {
    current: Option<Capture>,
    discovery: bool,
    refresh: InterfaceRefresh,
    alarm: Pin<Box<Sleep>>,
    changes: NetworkChanges,
}
impl Scanner {
    pub fn new(
        bound: &[SocketAddr],
        discovery: bool,
        addresses: &mut crate::addresses::Addresses<'_>,
        comm: &mut gnunet_udp_communicator_host::communicator::Communicator<'_>,
        changes: NetworkChanges,
    ) -> Result<Self, crate::Cause> {
        let initial = Snapshot::capture(bound, discovery)?.install(addresses, comm)?;
        Ok(Self::with_capture(initial, discovery, changes)?)
    }
    fn with_capture(
        capture: Capture,
        discovery: bool,
        changes: NetworkChanges,
    ) -> io::Result<Self> {
        let next_scan = Instant::now() + PERIODIC_SCAN;
        Ok(Self {
            current: Some(capture),
            discovery,
            refresh: InterfaceRefresh::new(Default::default(), next_scan, PERIODIC_SCAN)?,
            alarm: Box::pin(tokio::time::sleep_until(next_scan)),
            changes,
        })
    }
    pub fn install(
        &mut self,
        replacement: Snapshot<'_>,
        addresses: &mut crate::addresses::Addresses<'_>,
        comm: &mut gnunet_udp_communicator_host::communicator::Communicator<'_>,
    ) -> Result<(), crate::Cause> {
        self.current = Some(replacement.install(addresses, comm)?);
        Ok(())
    }
    pub fn classify(&self, address: SocketAddr) -> io::Result<u32> {
        let now = Instant::now();
        let rows = self
            .current
            .as_ref()
            .and_then(|capture| (now < capture.fresh_until).then_some(capture.rows.as_slice()));
        Ok(ip_network(rows, address).value())
    }
    pub fn retire_expired(
        &mut self,
        addresses: &mut crate::addresses::Addresses<'_>,
        comm: &mut gnunet_udp_communicator_host::communicator::Communicator<'_>,
    ) -> Result<bool, crate::Cause> {
        self.retire_expired_at(Instant::now(), addresses, comm)
    }
    /// A native change hint revokes discovery authority immediately. Keep the
    /// remaining publication snapshot on its own lease until a scan completes.
    pub fn observe_change(
        &mut self,
        cx: &mut Context<'_>,
        comm: &mut gnunet_udp_communicator_host::communicator::Communicator<'_>,
    ) -> Result<bool, crate::Cause> {
        if self.changes.poll_changed(cx).is_pending() {
            return Ok(false);
        }
        self.refresh.request_refresh();
        if self.discovery {
            comm.prepare_interfaces(&[])?.commit();
            comm.retire_discovery_routes();
        }
        Ok(true)
    }
    fn retire_expired_at(
        &mut self,
        now: Instant,
        addresses: &mut crate::addresses::Addresses<'_>,
        comm: &mut gnunet_udp_communicator_host::communicator::Communicator<'_>,
    ) -> Result<bool, crate::Cause> {
        if self
            .current
            .as_ref()
            .is_none_or(|capture| now < capture.fresh_until)
        {
            return Ok(false);
        }
        // Retire the expired lease without claiming that a new scan succeeded.
        let discovery = self
            .discovery
            .then(|| comm.prepare_interfaces(&[]))
            .transpose()?;
        addresses.retire_interfaces();
        if let Some(discovery) = discovery {
            discovery.commit();
            comm.retire_discovery_routes();
        }
        self.current = None;
        Ok(true)
    }
    pub fn poll_refresh<'bound>(
        &mut self,
        cx: &mut Context<'_>,
        bound: &'bound [SocketAddr],
    ) -> Poll<io::Result<Option<Snapshot<'bound>>>> {
        self.refresh.poll(cx).map(|result| match result? {
            InterfaceRefreshResult::Captured { started_at, rows } => {
                Snapshot::from_rows(bound, self.discovery, started_at, rows).map(Some)
            }
            InterfaceRefreshResult::Superseded => Ok(None),
        })
    }

    /// Register the earliest deadline only when the runtime would sleep. A
    /// paused identity can postpone scanning, but cannot extend the capture's lease.
    pub fn poll_wake(&mut self, cx: &mut Context<'_>, scan_enabled: bool) -> Poll<()> {
        let expiry = self.current.as_ref().map(|capture| capture.fresh_until);
        let scan = scan_enabled.then(|| self.refresh.next()).flatten();
        let Some(next) = expiry.into_iter().chain(scan).min() else {
            return Poll::Pending;
        };
        if self.alarm.deadline() != next {
            self.alarm.as_mut().reset(next);
        }
        self.alarm.as_mut().poll(cx)
    }
}

impl Snapshot<'_> {
    fn advertised_addresses(&self) -> impl Iterator<Item = PortableEndpoint> {
        self.bound.iter().flat_map(|&local| {
            self.capture.rows.iter().filter_map(move |row| {
                row.source_for_listener(local)
                    .and_then(|address| PortableEndpoint::new(address).ok())
            })
        })
    }
    fn discovery_interfaces(
        &self,
    ) -> io::Result<Vec<gnunet_udp_communicator_host::discovery::Interface>> {
        use gnunet_udp_communicator_host::discovery::Interface;
        use std::net::{IpAddr, Ipv4Addr};
        let mut interfaces = Vec::new();
        interfaces
            .try_reserve_exact(self.capture.rows.len().min(MAX_DISCOVERY_INTERFACES))
            .map_err(io::Error::other)?;
        for row in self
            .capture
            .rows
            .iter()
            .filter(|row| !row.is_loopback() && row.index != 0)
        {
            let Some(listener) = self
                .bound
                .iter()
                .copied()
                .find(|&local| row.source_for_listener(local).is_some())
            else {
                continue;
            };
            let broadcast = match (row.address.ip(), row.netmask) {
                (IpAddr::V4(ip), Some(IpAddr::V4(mask))) if row.supports_ipv4_broadcast() => {
                    Some(Ipv4Addr::from(u32::from(ip) | !u32::from(mask)))
                }
                (IpAddr::V4(_), _) => continue,
                (IpAddr::V6(_), _) => None,
            };
            if row.address.ip().is_unspecified() || row.address.ip().is_multicast() {
                continue;
            }
            // The signature covers the captured sockaddr. Packet source
            // selection uses the interface index, not an inferred scope field.
            let mut source = row.address;
            source.set_port(listener.port());
            let row = Interface {
                source,
                index: row.index,
                broadcast,
            };
            if !interfaces.contains(&row) {
                if interfaces.len() == MAX_DISCOVERY_INTERFACES {
                    return Err(io::Error::other("UDP discovery interface capacity"));
                }
                interfaces.push(row);
            }
        }
        Ok(interfaces)
    }
}

#[cfg(test)]
mod tests;
