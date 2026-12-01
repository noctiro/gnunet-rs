//! Bounded gateway construction retaining original owners on every refusal.
use super::{
    Error, Gateway, GatewayLimits, GatewayReport, PacketSource, RejectedGateway, Requests,
    ResolverJobs, Server, Upstream,
};
use crate::core;
use gnunet_types::Error as Fault;
use tokio::time::Instant;

struct Parts<'id> {
    jobs: ResolverJobs<'id>,
    requests: Requests<'id>,
}
impl<'id> Gateway<'id> {
    /// Adopt one original application flow into the existing service. Drive the
    /// same gateway after admission; no detached task or new IPC service starts.
    /// Refusal returns the native owner for explicit callback retirement.
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    #[expect(
        clippy::result_large_err,
        reason = "Refusal preserves the original native flow without a fallible error allocation"
    )]
    pub fn admit_flow(
        &mut self,
        flow: gnunet_native::dns_proxy::UdpFlow,
    ) -> Result<(), crate::packet_source::RejectedFlow> {
        if self.closing {
            return Err(crate::packet_source::RejectedFlow {
                error: std::io::ErrorKind::NotConnected.into(),
                flow,
            });
        }
        self.packets.admit_flow(flow)
    }
    /// Packet source must already own its native resources. Attaching it is not
    /// a routing-setup ACK. Resolver construction alone opens/sends no socket.
    #[expect(
        clippy::result_large_err,
        reason = "Rejected construction retains both original physical owners for explicit no-clock retirement, without a fallible error allocation"
    )]
    pub fn new(
        server: Server<'id>,
        packets: PacketSource<'id>,
        exit: std::net::IpAddr,
        limits: GatewayLimits,
    ) -> Result<Self, RejectedGateway<'id>> {
        let mut stub = match Upstream::start(limits.resolver_sockets, core::MAX_DNS_BYTES) {
            Ok(stub) => stub,
            Err(error) => {
                return Err(RejectedGateway {
                    error: error.into(),
                    server,
                    packets,
                    upstream: None,
                });
            }
        };
        if let Err(error) = stub.add_dns_sa(std::net::SocketAddr::new(exit, 53)) {
            return Err(RejectedGateway {
                error: error.into(),
                server,
                packets,
                upstream: Some(stub),
            });
        }
        Self::with_upstream(server, packets, stub, limits)
    }
    /// Adopt a configured upstream with no live requests, including sockets
    /// reserved before capture opened. A mismatched capture exemption refuses
    /// construction.
    #[expect(
        clippy::result_large_err,
        reason = "Rejected construction retains original native owners for explicit retirement"
    )]
    pub fn with_upstream(
        mut server: Server<'id>,
        mut packets: PacketSource<'id>,
        stub: Upstream,
        limits: GatewayLimits,
    ) -> Result<Self, RejectedGateway<'id>> {
        if let Some(error) = packets.take_startup_error() {
            return Err(RejectedGateway {
                error: Error::Io(error),
                server,
                packets,
                upstream: Some(stub),
            });
        }
        let prepared = (|| -> Result<Parts<'id>, Error> {
            let slot_count = stub.slot_count();
            if !packets.initialized()
                || !packets.matches_upstream(&stub)
                || slot_count != limits.resolver_sockets
                || stub.is_stopped()
                || stub.pending_requests() != 0
                || limits.request_lifetime.is_zero()
                || limits.request_hard_lifetime < limits.request_lifetime
            {
                return Err(Fault::InvalidInput.into());
            }
            for d in [limits.request_lifetime, limits.request_hard_lifetime] {
                if Instant::now().checked_add(d).is_none() || u64::try_from(d.as_micros()).is_err()
                {
                    return Err(Fault::Overflow.into());
                }
            }
            let count = server.engine().request_capacity();
            Ok(Parts {
                jobs: ResolverJobs::new(slot_count)?,
                requests: Requests::new(count)?,
            })
        })();
        let Parts { jobs, requests } = match prepared {
            Ok(p) => p,
            Err(error) => {
                return Err(RejectedGateway {
                    error,
                    server,
                    packets,
                    upstream: Some(stub),
                });
            }
        };
        let source = match server.engine_mut().attach_source() {
            Ok(source) => source,
            Err(error) => {
                return Err(RejectedGateway {
                    error: error.into(),
                    server,
                    packets,
                    upstream: Some(stub),
                });
            }
        };
        Ok(Self {
            server,
            packets,
            source,
            stub,
            jobs,
            requests,
            limits,
            held_input: None,
            class: 0,
            closing: false,
            source_done: false,
            upstream_done: false,
            source_settled: false,
            source_attached: true,
            source_suspended: false,
            timer: Box::pin(tokio::time::sleep_until(Instant::now())),
            report: GatewayReport::default(),
        })
    }
}
