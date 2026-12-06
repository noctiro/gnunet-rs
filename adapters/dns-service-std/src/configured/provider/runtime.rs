//! Incoming native flow admission, bounded TCP relays and original stop completion.
use crate::configured::Failure;
use crate::{
    Gateway,
    flow_relay::{RelayPool, RelayPoolProgress, RelayReport, SiteLocalTcpRelay},
};
use gnunet_apple_dns_proxy::SiteLocalInterface;
use gnunet_apple_dns_proxy::{
    FlowId, SiteLocalTcpAuthority, TcpInterfaceObservedAt,
    provider::{AcceptedFlow, Controller, Event, Session, StopRequest},
};
use gnunet_dns_config::configuration::provider::Provider;
use gnunet_program_host::reporting::Reporter;
use std::{
    io,
    task::{Context, Poll},
};

pub(crate) enum Progress {
    Activity,
    Stop,
}
pub(super) struct Resources {
    relays: RelayPool,
    site_local_tcp_interface: Option<SiteLocalInterface>,
    upstream: crate::upstream::ProviderUpstreamLimits,
}
impl Resources {
    pub(super) fn prepare(policy: &Provider) -> Result<Self, Failure> {
        Ok(Self {
            relays: RelayPool::new(policy.tcp_flows, policy.tcp)?,
            site_local_tcp_interface: policy.site_local_tcp_interface,
            upstream: crate::upstream::ProviderUpstreamLimits {
                readiness_timeout: policy.tcp.open_timeout,
                send_timeout: policy.send_timeout,
            },
        })
    }
}

pub(crate) struct Runtime<'provider> {
    controller: &'provider mut Controller,
    session: Session,
    resources: Resources,
    stop: Option<StopRequest>,
    closing: bool,
    relays_done: bool,
    cursor: usize,
}
impl<'provider> Runtime<'provider> {
    pub(super) fn new(
        controller: &'provider mut Controller,
        session: Session,
        resources: Resources,
    ) -> Self {
        Self {
            controller,
            session,
            resources,
            stop: None,
            closing: false,
            relays_done: false,
            cursor: 0,
        }
    }
    pub(super) fn is_closing(&self) -> bool {
        self.closing
    }
    pub fn session(&self) -> Session {
        self.session.clone()
    }
    pub fn upstream_limits(&self) -> crate::upstream::ProviderUpstreamLimits {
        self.resources.upstream
    }
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        gateway: &mut Gateway<'_>,
        reports: &Reporter,
    ) -> Poll<Result<Progress, Failure>> {
        if self.closing {
            return Poll::Ready(Ok(Progress::Stop));
        }
        for offset in 0..2 {
            let class = (self.cursor + offset) % 2;
            let result = if class == 0 {
                self.poll_incoming(cx, gateway, reports)
            } else {
                self.poll_relays(cx, reports)
                    .map(|()| Ok(Progress::Activity))
            };
            if result.is_ready() {
                self.cursor = (class + 1) % 2;
                return result;
            }
        }
        Poll::Pending
    }
    fn poll_incoming(
        &mut self,
        cx: &mut Context<'_>,
        gateway: &mut Gateway<'_>,
        reports: &Reporter,
    ) -> Poll<Result<Progress, Failure>> {
        match self.controller.poll_event(cx) {
            Poll::Ready(Ok(Event::Stop(mut stop))) => {
                stop.begin_drain();
                self.stop = Some(stop);
                self.close();
                Poll::Ready(Ok(Progress::Stop))
            }
            Poll::Ready(Ok(Event::Start(start))) => {
                start.reject();
                Poll::Ready(Err(
                    "DNS provider received a second start before stopping".into()
                ))
            }
            Poll::Ready(Ok(Event::Flow(flow))) => {
                self.admit(flow, gateway, reports);
                Poll::Ready(Ok(Progress::Activity))
            }
            Poll::Ready(Err(error)) => {
                self.close();
                Poll::Ready(Err(error.into()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
    fn admit(&mut self, incoming: AcceptedFlow, gateway: &mut Gateway<'_>, reports: &Reporter) {
        let result: Result<(), Failure> = (|| {
            match incoming {
                AcceptedFlow::Udp(loan) => {
                    let flow = loan.adopt()?;
                    if let Err(refused) = gateway.admit_flow(flow) {
                        return Err(refused.error.into());
                    }
                }
                AcceptedFlow::Tcp(loan) => {
                    if !self.resources.relays.has_capacity() {
                        return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock).into());
                    }
                    self.resources
                        .relays
                        .admit_native(loan.adopt()?, self.resources.site_local_tcp_interface)?;
                }
            }
            Ok(())
        })();
        if let Err(error) = result {
            reports.warning(
                "dns.provider.flow-refused",
                format_args!("dns original provider flow refused: {error}"),
            );
        }
    }
    fn poll_relays(&mut self, cx: &mut Context<'_>, reports: &Reporter) -> Poll<()> {
        match self.resources.relays.poll(cx, None) {
            Poll::Ready(RelayPoolProgress::Finished { flow, report }) => {
                report_relay(reports, flow, &report);
                Poll::Ready(())
            }
            Poll::Ready(RelayPoolProgress::Stopped) => {
                self.relays_done = true;
                Poll::Ready(())
            }
            Poll::Ready(RelayPoolProgress::Activity) => Poll::Ready(()),
            _ => Poll::Pending,
        }
    }
    pub fn close(&mut self) {
        if !self.closing {
            self.closing = true;
            if self.stop.is_none() {
                self.controller.shutdown_handle().request_shutdown();
            }
            self.resources.relays.close();
        }
    }
    pub fn poll_cleanup(
        &mut self,
        cx: &mut Context<'_>,
        host_drained: bool,
        reports: &Reporter,
    ) -> Poll<Result<(), Failure>> {
        self.close();
        let mut activity = false;
        if self.stop.is_none() {
            match self.controller.poll_event(cx) {
                Poll::Ready(Ok(Event::Stop(mut stop))) => {
                    stop.begin_drain();
                    self.stop = Some(stop);
                }
                Poll::Ready(Ok(Event::Start(start))) => {
                    start.reject();
                    activity = true;
                }
                Poll::Ready(Ok(Event::Flow(flow))) => {
                    drop(flow);
                    activity = true;
                }
                _ => {}
            }
        }
        if !self.relays_done {
            activity |= self.poll_relays(cx, reports).is_ready();
        }
        if !host_drained || !self.relays_done {
            if activity {
                cx.waker().wake_by_ref();
            }
            return Poll::Pending;
        }
        match self.stop.as_mut() {
            Some(stop) => stop
                .poll_complete(cx)
                .map(|result| result.map_err(Into::into)),
            None => Poll::Ready(Ok(())),
        }
    }
}

fn report_relay(reports: &Reporter, flow: FlowId, report: &RelayReport) {
    let failed = report.first_error.is_some()
        || report.retirement.as_ref().is_some_and(|r| r.has_failure())
        || report
            .upstream_retirement
            .as_ref()
            .is_some_and(|r| r.has_failure());
    if let Some(site) = report.site_local_tcp {
        let (index, source) = match site {
            SiteLocalTcpRelay::NotStarted => (0, "none"),
            SiteLocalTcpRelay::Started(route) => {
                (route.interface_index.get(), route_source(route.authority))
            }
        };
        let status = if failed {
            "failed"
        } else if report.application_eof && report.upstream_eof {
            "completed"
        } else {
            "stopped"
        };
        let error = match report.first_error.as_ref().map(io::Error::kind) {
            None if failed => "retirement",
            None => "none",
            Some(io::ErrorKind::Unsupported) => "unsupported",
            Some(io::ErrorKind::InvalidData) => "invalid_data",
            Some(io::ErrorKind::NetworkUnreachable) => "network_unreachable",
            Some(io::ErrorKind::TimedOut) => "timed_out",
            Some(_) => "io",
        };
        reports.debug(
            "dns.provider.site-local-tcp-route",
            format_args!(
                "GNUNET_SITE_TCP_RELAY flow={flow} interface={index} source={source} status={status} error={error} sent={} received={}",
                report.application_to_upstream, report.upstream_to_application,
            ),
        );
    }
    if failed {
        reports.warning(
            "dns.provider.tcp-retired",
            format_args!("dns original TCP flow {flow}: {report:?}"),
        );
    }
}

fn route_source(authority: SiteLocalTcpAuthority) -> &'static str {
    use SiteLocalTcpAuthority::*;
    use TcpInterfaceObservedAt::{AfterOpen, BeforeOpen};
    match authority {
        ApplicationBinding(BeforeOpen) => "application_before_open",
        ApplicationBinding(AfterOpen) => "application_after_open",
        FlowInterface(BeforeOpen) => "flow_before_open",
        FlowInterface(AfterOpen) => "flow_after_open",
        EndpointInterface => "endpoint_interface",
        AddressScope => "address_scope",
        UrlZone => "url_zone",
        ConfiguredDefault => "configured_default",
    }
}
