//! Packet transport independent of helper process and native device ownership.
#[cfg(feature = "tun-device")]
mod device;
mod events;
pub(super) use events::{OutputStop, PendingOutput, SourceEvent, Write};
pub use events::{PacketExposure, Retirement};
mod input;
#[cfg(dns_ip_sources)]
use input::ReplyOwner;
pub(super) use input::{OriginalInput, ReplyPermit};
#[cfg(any(dns_raw_sources, test))]
mod raw;
#[cfg(dns_raw_sources)]
use raw::Route;
#[cfg(target_os = "linux")]
mod transparent;
#[cfg(target_os = "linux")]
pub use gnunet_native::transparent_dns::TransparentPort;
#[cfg(target_os = "linux")]
pub use transparent::{TransparentFamilies, TransparentInterfaces, TransparentRetirement};
#[cfg(apple_dns_proxy)]
mod flows;
#[cfg(apple_dns_proxy)]
pub use flows::{FlowLimits, FlowRetirement, RejectedFlow};
#[cfg(windows)]
mod divert;
#[cfg(windows)]
mod wfp;
#[cfg(dns_helper_source)]
use crate::transport::{Helper, HelperEvent};
use crate::{Error, core};
#[cfg(feature = "tun-device")]
use device::Device;
#[cfg(windows)]
use divert::Capture;
#[cfg(windows)]
pub use divert::CaptureRetirement;
#[cfg(dns_ip_sources)]
use gnunet_service_runtime::framing::OwnedFrame;
#[cfg(feature = "tun-device")]
use gnunet_tun_host::AsyncTun;
use std::{
    fmt, io,
    task::{Context, Poll},
};
use tokio::time::Instant;
#[cfg(windows)]
pub use wfp::{WfpLimits, WfpRetirement};

pub(super) fn route_refusal(error: &Error) -> bool {
    #[cfg(windows)]
    if let Error::Io(error) = error {
        return error
            .get_ref()
            .is_some_and(|cause| cause.is::<gnunet_native::windivert::RouteUnavailable>());
    }
    let _ = error;
    false
}
enum Backend<'id> {
    #[cfg(dns_helper_source)]
    Helper(Box<Helper<'id>>),
    #[cfg(feature = "tun-device")]
    Device(Box<Device<'id>>),
    #[cfg(target_os = "linux")]
    Transparent(Box<transparent::Transparent<'id>>),
    #[cfg(windows)]
    Capture(Box<Capture<'id>>),
    #[cfg(windows)]
    Wfp(Box<wfp::Wfp<'id>>),
    #[cfg(apple_dns_proxy)]
    Flows(Box<flows::Flows<'id>>),
}
/// One explicit packet source with a single original outbound operation.
/// The caller retains this owner across canceled waits and drives retirement.
pub struct PacketSource<'id>(Backend<'id>);

pub(crate) enum SubmissionError {
    Prepare(gnunet_types::Error),
    Admit(Error),
    Rollback(gnunet_types::Error),
}

impl SubmissionError {
    fn rollback<'id>(self, engine: &mut core::Engine<'id>, effect: core::Effect<'id>) -> Self {
        engine
            .reject_prepared(effect)
            .err()
            .map_or(self, Self::Rollback)
    }
}

impl fmt::Debug for PacketSource<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let backend = match &self.0 {
            #[cfg(dns_helper_source)]
            Backend::Helper(_) => "helper",
            #[cfg(feature = "tun-device")]
            Backend::Device(_) => "tun",
            #[cfg(target_os = "linux")]
            Backend::Transparent(_) => "transparent",
            #[cfg(windows)]
            Backend::Capture(_) => "windivert",
            #[cfg(windows)]
            Backend::Wfp(_) => "wfp",
            #[cfg(apple_dns_proxy)]
            Backend::Flows(_) => "apple-flow",
        };
        f.debug_struct("DnsPacketSource")
            .field("backend", &backend)
            .finish_non_exhaustive()
    }
}
impl<'id> PacketSource<'id> {
    /// Adopt the original helper, including any post-spawn startup error.
    #[cfg(dns_helper_source)]
    pub fn helper(helper: Helper<'id>) -> Self {
        Self(Backend::Helper(Box::new(helper)))
    }
    /// Adopt an already configured native TUN. Its original owner controls
    /// device provenance and administrative effects; this port does not rebind it.
    ///
    /// # Panics
    /// Requires an entered Tokio runtime with time enabled for native deadlines.
    #[cfg(feature = "tun-device")]
    pub fn device(device: AsyncTun) -> Self {
        Self(Backend::Device(Box::new(Device::new(device))))
    }
    /// Create bounded, explicitly adopted application flows. The provider host
    /// owns admission and upstream exclusion; no system DNS policy is installed.
    ///
    /// # Errors
    /// Refuses invalid bounds or allocation failure.
    ///
    /// # Panics
    /// Requires an entered Tokio runtime with time enabled.
    #[cfg(apple_dns_proxy)]
    pub fn application_flows(limits: FlowLimits) -> Result<Self, gnunet_types::Error> {
        Ok(Self(Backend::Flows(Box::new(flows::Flows::new(limits)?))))
    }
    /// Adopt an original provider flow on its owning thread. Refusal preserves
    /// the original owner for explicit close and callback retirement.
    #[cfg(apple_dns_proxy)]
    #[expect(
        clippy::result_large_err,
        reason = "Refusal returns the original native flow without requiring a fallible error allocation"
    )]
    pub fn admit_flow(
        &mut self,
        flow: gnunet_apple_dns_proxy::UdpFlow,
    ) -> Result<(), RejectedFlow> {
        match &mut self.0 {
            Backend::Flows(flows) => flows.insert(flow),
            #[cfg(dns_ip_sources)]
            _ => Err(RejectedFlow {
                error: io::ErrorKind::Unsupported.into(),
                flow,
            }),
        }
    }
    pub(crate) fn defers_settlement(&self) -> bool {
        match &self.0 {
            #[cfg(windows)]
            Backend::Wfp(_) => true,
            #[cfg(apple_dns_proxy)]
            Backend::Flows(_) => true,
            #[cfg(dns_ip_sources)]
            _ => false,
        }
    }
    /// Open an explicit installed WinDivert provider with the original bound
    /// upstream sockets excluded from capture for the lifetime of this source.
    ///
    /// # Panics
    /// Requires an entered Tokio runtime with time enabled.
    #[cfg(windows)]
    pub fn capture(
        driver: &gnunet_native::windivert::Driver,
        reservations: gnunet_dnsstub_host::SocketReservations,
        limits: gnunet_native::windivert::Limits,
    ) -> io::Result<Self> {
        Ok(Self(Backend::Capture(Box::new(Capture::open(
            driver,
            reservations,
            limits,
        )?))))
    }
    /// Start the installed Windows WFP driver with the exact original bound
    /// DNSSTUB UDP sockets. Capture starts only after native START succeeds.
    ///
    /// # Errors
    /// Returns a startup timeout, original device or socket admission error.
    ///
    /// # Panics
    /// Requires an entered Tokio runtime with time enabled.
    #[cfg(windows)]
    pub async fn wfp(
        reservations: gnunet_dnsstub_host::SocketReservations,
        limits: WfpLimits,
    ) -> io::Result<Self> {
        Ok(Self(Backend::Wfp(Box::new(
            wfp::Wfp::open(reservations, limits).await?,
        ))))
    }
    /// Open transparent UDP DNS on explicit Linux ingress interfaces.
    /// The deployment supplies PREROUTING interception and mark exclusion.
    /// Every selected ingress family must bind the distinct capture port
    /// before capture starts.
    ///
    /// # Errors
    /// Returns native listener, ingress or bypass-mark preparation errors.
    ///
    /// # Panics
    /// Requires an entered Tokio runtime with I/O and time enabled.
    #[cfg(target_os = "linux")]
    pub async fn transparent(
        reservations: gnunet_dnsstub_host::SocketReservations,
        families: TransparentFamilies,
        port: TransparentPort,
        bypass_mark: std::num::NonZeroU32,
        interfaces: TransparentInterfaces,
    ) -> io::Result<Self> {
        Ok(Self(Backend::Transparent(Box::new(
            transparent::Transparent::open(reservations, families, port, bypass_mark, interfaces)
                .await?,
        ))))
    }
    pub(crate) fn matches_upstream(&self, stub: &crate::Upstream) -> bool {
        match &self.0 {
            #[cfg(target_os = "linux")]
            Backend::Transparent(source) => source.matches(stub),
            #[cfg(windows)]
            Backend::Capture(capture) => capture.matches(stub),
            #[cfg(windows)]
            Backend::Wfp(source) => source.matches(stub),
            #[cfg(any(dns_helper_source, feature = "tun-device", apple_dns_proxy))]
            _ => {
                let _ = stub;
                true
            }
        }
    }
    pub(crate) fn initialized(&self) -> bool {
        match &self.0 {
            #[cfg(dns_helper_source)]
            Backend::Helper(helper) => helper.initialized(),
            #[cfg(feature = "tun-device")]
            Backend::Device(device) => device.initialized(),
            #[cfg(target_os = "linux")]
            Backend::Transparent(source) => source.initialized(),
            #[cfg(windows)]
            Backend::Capture(capture) => capture.initialized(),
            #[cfg(windows)]
            Backend::Wfp(source) => source.initialized(),
            #[cfg(apple_dns_proxy)]
            Backend::Flows(flows) => flows.initialized(),
        }
    }
    pub(crate) fn take_startup_error(&mut self) -> Option<io::Error> {
        match &mut self.0 {
            #[cfg(dns_helper_source)]
            Backend::Helper(helper) => helper.take_startup_error(),
            #[cfg(feature = "tun-device")]
            Backend::Device(_) => None,
            #[cfg(target_os = "linux")]
            Backend::Transparent(_) => None,
            #[cfg(windows)]
            Backend::Capture(_) => None,
            #[cfg(windows)]
            Backend::Wfp(source) => source.take_startup_error(),
            #[cfg(apple_dns_proxy)]
            Backend::Flows(_) => None,
        }
    }
    pub(crate) fn writable(&self) -> bool {
        match &self.0 {
            #[cfg(dns_helper_source)]
            Backend::Helper(helper) => helper.writable(),
            #[cfg(feature = "tun-device")]
            Backend::Device(device) => device.writable(),
            #[cfg(target_os = "linux")]
            Backend::Transparent(source) => source.writable(),
            #[cfg(windows)]
            Backend::Capture(capture) => capture.writable(),
            #[cfg(windows)]
            Backend::Wfp(source) => source.writable(),
            #[cfg(apple_dns_proxy)]
            Backend::Flows(flows) => flows.writable(),
        }
    }
    /// Submit one reply through its original backend. A refused operation
    /// restores the prepared core state and returns its unconsumed permit.
    #[cfg_attr(
        any(windows, target_os = "linux"),
        expect(
            clippy::result_large_err,
            reason = "The reply permit retains the original native route and is returned without allocation"
        )
    )]
    pub(crate) fn submit(
        &mut self,
        engine: &mut core::Engine<'id>,
        until: Instant,
        permit: ReplyPermit<'id>,
    ) -> Result<core::Effect<'id>, (SubmissionError, ReplyPermit<'id>)> {
        match &mut self.0 {
            #[cfg(apple_dns_proxy)]
            Backend::Flows(flows) => flows.submit(engine, until, permit),
            #[cfg(dns_ip_sources)]
            _ => self.submit_encoded(engine, until, permit),
        }
    }

    #[cfg(dns_ip_sources)]
    #[cfg_attr(
        any(windows, target_os = "linux"),
        expect(
            clippy::result_large_err,
            reason = "The reply permit retains the original native route and is returned without allocation"
        )
    )]
    fn submit_encoded(
        &mut self,
        engine: &mut core::Engine<'id>,
        until: Instant,
        permit: ReplyPermit<'id>,
    ) -> Result<core::Effect<'id>, (SubmissionError, ReplyPermit<'id>)> {
        let (effect, frame) = match self.prepare_encoded(engine, permit.request(), &permit) {
            Ok(output) => output,
            Err(error) => return Err((SubmissionError::Prepare(error), permit)),
        };
        match self.queue_encoded(effect, frame, until, permit) {
            Ok(()) => Ok(effect),
            Err((error, permit)) => Err((
                SubmissionError::Admit(error).rollback(engine, effect),
                permit,
            )),
        }
    }

    #[cfg(dns_ip_sources)]
    fn prepare_encoded(
        &self,
        engine: &mut core::Engine<'id>,
        request: core::Request<'id>,
        permit: &ReplyPermit<'id>,
    ) -> Result<(core::Effect<'id>, OwnedFrame), gnunet_types::Error> {
        match (&self.0, &permit.owner) {
            #[cfg(dns_helper_source)]
            (Backend::Helper(helper), ReplyOwner::Raw(reply))
                if matches!(reply.route, Route::None) =>
            {
                permit.prepare_with(engine, request, |dns| {
                    reply.helper(dns, helper.frame_capacity())
                })
            }
            #[cfg(feature = "tun-device")]
            (Backend::Device(device), ReplyOwner::Raw(reply))
                if matches!(reply.route, Route::None) =>
            {
                permit.prepare_with(engine, request, |dns| {
                    reply.packet(dns, device.packet_capacity())
                })
            }
            #[cfg(target_os = "linux")]
            (Backend::Transparent(source), ReplyOwner::Transparent(endpoint))
                if source.accepts(endpoint) =>
            {
                if !source.writable() {
                    return Err(gnunet_types::Error::WouldBlock);
                }
                permit.prepare_with(engine, request, OwnedFrame::copy_from)
            }
            #[cfg(windows)]
            (Backend::Capture(_), ReplyOwner::Raw(reply))
                if matches!(reply.route, Route::Captured(_)) =>
            {
                permit.prepare_with(engine, request, |dns| {
                    reply.packet(dns, usize::from(u16::MAX) + 40)
                })
            }
            #[cfg(windows)]
            (Backend::Wfp(source), ReplyOwner::Wfp(endpoint)) if source.accepts(endpoint) => {
                if !source.writable() {
                    return Err(gnunet_types::Error::WouldBlock);
                }
                permit.prepare_with(engine, request, OwnedFrame::copy_from)
            }
            _ => Err(gnunet_types::Error::StaleGeneration),
        }
    }
    #[cfg(dns_ip_sources)]
    #[cfg_attr(
        any(windows, target_os = "linux"),
        expect(
            clippy::result_large_err,
            reason = "The reply permit retains the original native route and is returned without allocation"
        )
    )]
    fn queue_encoded(
        &mut self,
        effect: core::Effect<'id>,
        frame: OwnedFrame,
        until: Instant,
        permit: ReplyPermit<'id>,
    ) -> Result<(), (Error, ReplyPermit<'id>)> {
        // The same permit selected and encoded this backend's output above.
        // A refused frame can be discarded; the engine still owns the DNS body.
        match &mut self.0 {
            #[cfg(dns_helper_source)]
            Backend::Helper(helper) => helper
                .queue(effect, frame, until)
                .map_err(|(error, _)| (error, permit)),
            #[cfg(feature = "tun-device")]
            Backend::Device(device) => device
                .queue(effect, frame, until)
                .map_err(|(error, _)| (error, permit)),
            #[cfg(target_os = "linux")]
            Backend::Transparent(source) => source
                .queue(effect, frame, until, permit)
                .map_err(|(error, _, permit)| (error, permit)),
            #[cfg(windows)]
            Backend::Capture(capture) => {
                let ReplyOwner::Raw(reply) = &permit.owner else {
                    return Err((gnunet_types::Error::StaleGeneration.into(), permit));
                };
                capture
                    .queue(effect, frame, until, &reply.route)
                    .map_err(|(error, _)| (error, permit))
            }
            #[cfg(windows)]
            Backend::Wfp(source) => source
                .queue(effect, frame, until, permit)
                .map_err(|(error, _, permit)| (error, permit)),
            #[cfg(apple_dns_proxy)]
            Backend::Flows(_) => Err((gnunet_types::Error::StaleGeneration.into(), permit)),
        }
    }
    pub(crate) fn cancel_output(
        &mut self,
        request: core::Request<'id>,
    ) -> Result<OutputStop, Error> {
        #[cfg(not(dns_output_cancel))]
        let _ = request;
        match &mut self.0 {
            #[cfg(dns_helper_source)]
            Backend::Helper(_) => Ok(OutputStop::SourceRequired),
            #[cfg(feature = "tun-device")]
            Backend::Device(device) => {
                device.cancel_output(request)?;
                Ok(OutputStop::Requested)
            }
            #[cfg(target_os = "linux")]
            Backend::Transparent(source) => {
                source.cancel_output(request)?;
                Ok(OutputStop::Requested)
            }
            #[cfg(windows)]
            Backend::Capture(capture) => {
                capture.cancel_output(request)?;
                Ok(OutputStop::Requested)
            }
            #[cfg(windows)]
            Backend::Wfp(source) => {
                source.cancel_output(request)?;
                Ok(OutputStop::Requested)
            }
            #[cfg(apple_dns_proxy)]
            Backend::Flows(flows) => {
                flows.cancel_output(request)?;
                Ok(OutputStop::Requested)
            }
        }
    }
    pub(crate) fn for_each_pending(&self, visit: impl FnMut(PendingOutput<'id>)) {
        match &self.0 {
            #[cfg(dns_helper_source)]
            Backend::Helper(helper) => {
                helper
                    .pending()
                    .into_iter()
                    .map(|(effect, written, total)| PendingOutput {
                        effect,
                        exposure: PacketExposure::PipePrefix(written),
                        total,
                    })
                    .for_each(visit);
            }
            #[cfg(feature = "tun-device")]
            Backend::Device(device) => device
                .pending()
                .into_iter()
                .map(|(effect, _, total)| PendingOutput {
                    effect,
                    exposure: PacketExposure::UnsubmittedPacket,
                    total,
                })
                .for_each(visit),
            #[cfg(target_os = "linux")]
            Backend::Transparent(source) => source.pending().into_iter().for_each(visit),
            #[cfg(windows)]
            Backend::Capture(capture) => capture.pending().into_iter().for_each(visit),
            #[cfg(windows)]
            Backend::Wfp(source) => source.pending().into_iter().for_each(visit),
            #[cfg(apple_dns_proxy)]
            Backend::Flows(flows) => flows.pending_outputs().for_each(visit),
        }
    }
    /// Close admission and request physical retirement of this original source.
    /// Helper stop retains its process; native device close retains its receipt.
    pub fn request_stop(&mut self) {
        match &mut self.0 {
            #[cfg(dns_helper_source)]
            Backend::Helper(helper) => helper.request_stop(),
            #[cfg(feature = "tun-device")]
            Backend::Device(device) => device.close(),
            #[cfg(target_os = "linux")]
            Backend::Transparent(source) => source.close(),
            #[cfg(windows)]
            Backend::Capture(capture) => capture.close(),
            #[cfg(windows)]
            Backend::Wfp(source) => source.close(),
            #[cfg(apple_dns_proxy)]
            Backend::Flows(flows) => flows.close(),
        }
    }
    pub(crate) fn take_immediate_retirement(&mut self) -> Option<Retirement> {
        match &mut self.0 {
            #[cfg(dns_helper_source)]
            Backend::Helper(_) => None,
            #[cfg(target_os = "linux")]
            Backend::Transparent(source) => source.take_retirement(),
            #[cfg(windows)]
            Backend::Capture(capture) => capture.take_retirement(),
            #[cfg(windows)]
            Backend::Wfp(source) => source.take_retirement(),
            #[cfg(apple_dns_proxy)]
            Backend::Flows(_) => None,
            #[cfg(feature = "tun-device")]
            Backend::Device(device) => match device.poll_retirement() {
                Poll::Ready(retired) => Some(retired),
                Poll::Pending => None,
            },
        }
    }
    /// Drive only retirement; no new read, write, provider or source is admitted.
    pub fn poll_retirement(&mut self, cx: &mut Context<'_>) -> Poll<Retirement> {
        let _ = &cx;
        match &mut self.0 {
            #[cfg(dns_helper_source)]
            Backend::Helper(helper) => helper.poll_exit(cx).map(Retirement::Helper),
            #[cfg(feature = "tun-device")]
            Backend::Device(device) => device.poll_retirement(),
            #[cfg(target_os = "linux")]
            Backend::Transparent(source) => source.poll_retirement(cx),
            #[cfg(windows)]
            Backend::Capture(capture) => capture.poll_retirement(cx),
            #[cfg(windows)]
            Backend::Wfp(source) => source.poll_retirement(cx),
            #[cfg(apple_dns_proxy)]
            Backend::Flows(flows) => flows.poll_retirement(cx),
        }
    }
    pub(crate) fn poll_guard(&mut self, cx: &mut Context<'_>) -> Poll<SourceEvent<'id>> {
        match &mut self.0 {
            #[cfg(dns_helper_source)]
            Backend::Helper(helper) => helper.poll_native_guard(cx).map(convert),
            #[cfg(feature = "tun-device")]
            Backend::Device(device) => device.poll_guard(cx),
            #[cfg(target_os = "linux")]
            Backend::Transparent(source) => source.poll_guard(cx),
            #[cfg(windows)]
            Backend::Capture(capture) => capture.poll_guard(cx),
            #[cfg(windows)]
            Backend::Wfp(source) => source.poll_guard(cx),
            #[cfg(apple_dns_proxy)]
            Backend::Flows(flows) => flows.poll_guard(cx),
        }
    }
    /// Poll normal operations after the gateway has serviced native guards.
    pub(crate) fn poll(&mut self, cx: &mut Context<'_>, admit: bool) -> Poll<SourceEvent<'id>> {
        let _ = admit;
        match &mut self.0 {
            #[cfg(dns_helper_source)]
            Backend::Helper(helper) => helper.poll(cx).map(convert),
            #[cfg(feature = "tun-device")]
            Backend::Device(device) => device.poll(cx),
            #[cfg(target_os = "linux")]
            Backend::Transparent(source) => source.poll(cx, admit),
            #[cfg(windows)]
            Backend::Capture(capture) => capture.poll(cx),
            #[cfg(windows)]
            Backend::Wfp(source) => source.poll(cx, admit),
            #[cfg(apple_dns_proxy)]
            Backend::Flows(flows) => flows.poll_admission(cx, admit),
        }
    }
}
#[cfg(dns_helper_source)]
fn convert(event: HelperEvent<'_>) -> SourceEvent<'_> {
    match event {
        HelperEvent::Frame(frame) => SourceEvent::Input(OriginalInput::from_helper(frame)),
        HelperEvent::Written {
            effect,
            bytes,
            complete,
        } => SourceEvent::Written {
            effect,
            observation: Write::Pipe { bytes, complete },
        },
        HelperEvent::Read(_) | HelperEvent::Stopping => SourceEvent::Activity,
        HelperEvent::Failed(error) => SourceEvent::Failed(error),
        HelperEvent::Exited(exit) => SourceEvent::Retired(Retirement::Helper(exit)),
    }
}
