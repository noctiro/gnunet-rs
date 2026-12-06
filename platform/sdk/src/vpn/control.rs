//! Original VPN provider, serialized command claims and matching completions.

use super::{
    EXPIRED, GnVpnCommand, GnVpnOptions, GnVpnPrefix, GnVpnToken, RETIRED, WAIT, WOULD_BLOCK,
};
use crate::{INVALID, OK, SETUP_ERROR};
use gnunet_node_host::VpnProvider;
use gnunet_vpn::RouteAction;
use gnunet_vpn_host::coordinator::{
    application::{self, Command, RouteSettlement},
    provider::{
        CloseOutcome, PacketCompletion, PacketOutcome, RequestId, RouteCompletion, RouteOutcome,
    },
};
#[cfg(unix)]
use std::os::fd::BorrowedFd;
use std::{
    io,
    mem::MaybeUninit,
    num::NonZeroU16,
    sync::{Mutex, MutexGuard},
    time::Duration,
};
use tokio::time::Instant;

#[derive(Default)]
struct Claims {
    route: Option<RequestId>,
    packet: Option<(RequestId, usize)>,
}

enum Source {
    Packets(application::Controller),
    #[cfg(unix)]
    Descriptor(application::descriptor::Controller),
}

impl Source {
    fn packets(&self) -> Option<&application::Controller> {
        match self {
            Self::Packets(source) => Some(source),
            #[cfg(unix)]
            Self::Descriptor(_) => None,
        }
    }

    fn next(&self, wait: Duration) -> Option<Command> {
        match self {
            Self::Packets(source) => source.next(wait),
            #[cfg(unix)]
            Self::Descriptor(source) => source.next(wait).map(|command| match command {
                application::descriptor::Command::Route(request) => Command::Route(request),
                application::descriptor::Command::Closed => Command::Closed,
            }),
        }
    }

    fn check_submission(&self, id: RequestId) -> io::Result<()> {
        match self {
            Self::Packets(source) => source.check_submission(id),
            #[cfg(unix)]
            Self::Descriptor(source) => source.check_submission(id),
        }
    }

    fn complete_route(&self, completion: RouteCompletion) -> io::Result<RouteSettlement> {
        match self {
            Self::Packets(source) => source.complete_route(completion),
            #[cfg(unix)]
            Self::Descriptor(source) => source.complete_route(completion),
        }
    }

    fn fence_packets(&self) {
        match self {
            Self::Packets(source) => source.fence_packets(),
            #[cfg(unix)]
            Self::Descriptor(source) => source.fence_packets(),
        }
    }

    fn revoke(&self, outcome: CloseOutcome) {
        match self {
            Self::Packets(source) => source.revoke(outcome),
            #[cfg(unix)]
            Self::Descriptor(source) => source.revoke(outcome),
        }
    }
}

/// Original application VPN control handle. Release after all calls complete.
pub struct GnVpn {
    source: Source,
    packet_capacity: usize,
    claims: Mutex<Claims>,
    reader: Mutex<()>,
}

impl GnVpn {
    fn new(source: Source, packet_capacity: usize) -> Self {
        Self {
            source,
            packet_capacity,
            claims: Mutex::default(),
            reader: Mutex::default(),
        }
    }

    pub(super) fn packet_capacity(&self) -> usize {
        self.packet_capacity
    }

    pub(super) fn next(
        &self,
        wait: Duration,
        command: &mut MaybeUninit<GnVpnCommand>,
        packet: &mut [MaybeUninit<u8>],
    ) -> i32 {
        let Ok(_reader) = self.reader.try_lock() else {
            return WOULD_BLOCK;
        };
        let Some(original) = self.source.next(wait) else {
            return WAIT;
        };
        let mut claims = lock(&self.claims);
        let mut output = GnVpnCommand::default();
        match original {
            Command::Route(request) => {
                output.kind = match request.action {
                    RouteAction::Install => 1,
                    RouteAction::Remove => 2,
                    _ => return SETUP_ERROR,
                };
                output.mtu = request.mtu;
                output.token = request.id.into();
                output.ipv4 = request.ipv4.map_or_else(GnVpnPrefix::default, Into::into);
                output.ipv6 = request.ipv6.map_or_else(GnVpnPrefix::default, Into::into);
                output.remaining_ms = remaining_ms(request.deadline);
                claims.route = Some(request.id);
            }
            Command::Write(original) => {
                let request = original.request();
                let bytes = original.bytes();
                output.kind = 3;
                output.token = request.id.into();
                output.packet_len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                output.remaining_ms = remaining_ms(request.deadline);
                let Some(destination) = packet.get_mut(..bytes.len()) else {
                    return SETUP_ERROR;
                };
                destination.write_copy_of_slice(bytes);
                claims.packet = Some((request.id, bytes.len()));
            }
            Command::Closed => {
                output.kind = 4;
            }
        }
        command.write(output);
        OK
    }

    pub(super) fn check_submission(&self, token: GnVpnToken) -> i32 {
        let claims = lock(&self.claims);
        let Some(id) = claims
            .route
            .into_iter()
            .chain(claims.packet.map(|(id, _)| id))
            .find(|&id| GnVpnToken::from(id) == token)
        else {
            return INVALID;
        };
        match self.source.check_submission(id) {
            Ok(()) => OK,
            Err(error) => match error.kind() {
                io::ErrorKind::TimedOut => EXPIRED,
                io::ErrorKind::Interrupted | io::ErrorKind::BrokenPipe => RETIRED,
                io::ErrorKind::InvalidInput => INVALID,
                _ => SETUP_ERROR,
            },
        }
    }

    pub(super) fn complete_route(&self, token: GnVpnToken, outcome: u32, detail: &str) -> i32 {
        let outcome = match outcome {
            1 => RouteOutcome::Installed,
            2 => RouteOutcome::Removed,
            3 | 4 => RouteOutcome::Failed {
                error: diagnostic(detail),
                routes_absent: outcome == 4,
            },
            _ => return INVALID,
        };
        self.route(token, |id| {
            self.source.complete_route(RouteCompletion { id, outcome })
        })
    }

    #[cfg(unix)]
    pub(super) fn install_descriptor<'fd>(
        &self,
        token: GnVpnToken,
        descriptor: impl FnOnce() -> BorrowedFd<'fd>,
    ) -> i32 {
        let Source::Descriptor(source) = &self.source else {
            return INVALID;
        };
        self.route(token, |id| source.installed(id, descriptor()))
    }

    pub(super) fn complete_write(&self, token: GnVpnToken, outcome: u32, detail: &str) -> i32 {
        let Some(source) = self.source.packets() else {
            return INVALID;
        };
        let mut claims = lock(&self.claims);
        let Some((id, bytes)) = claims
            .packet
            .filter(|(id, _)| GnVpnToken::from(*id) == token)
        else {
            return INVALID;
        };
        let outcome = match outcome {
            1 => PacketOutcome::Written { bytes },
            2 => PacketOutcome::Unsent {
                error: diagnostic(detail),
            },
            3 => PacketOutcome::Unknown {
                error: diagnostic(detail),
                exposed: true,
            },
            _ => return INVALID,
        };
        completion_status(
            &mut claims.packet,
            source
                .complete_write(PacketCompletion { id, outcome })
                .map(|()| OK),
        )
    }

    pub(super) fn receive(&self, packet: &[u8]) -> i32 {
        let Some(source) = self.source.packets() else {
            return INVALID;
        };
        status(source.receive(packet))
    }

    pub(super) fn fence(&self) -> i32 {
        self.source.fence_packets();
        OK
    }

    pub(super) fn revoke(&self, absent: u32, detail: &str) -> i32 {
        if absent > 1 {
            return INVALID;
        }
        self.source.revoke(CloseOutcome {
            routes_absent: absent == 1,
            error: (!detail.is_empty()).then(|| diagnostic(detail)),
        });
        OK
    }

    fn route(
        &self,
        token: GnVpnToken,
        finish: impl FnOnce(RequestId) -> io::Result<RouteSettlement>,
    ) -> i32 {
        let mut claims = lock(&self.claims);
        let Some(id) = claims.route.filter(|id| GnVpnToken::from(*id) == token) else {
            return INVALID;
        };
        let result = finish(id).map(|settlement| match settlement {
            RouteSettlement::Recorded => OK,
            RouteSettlement::Retired => RETIRED,
        });
        completion_status(&mut claims.route, result)
    }
}

fn lock<T>(state: &Mutex<T>) -> MutexGuard<'_, T> {
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) fn status(result: io::Result<()>) -> i32 {
    match result {
        Ok(()) => OK,
        Err(error) => match error.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::NotConnected => WOULD_BLOCK,
            io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => INVALID,
            _ => SETUP_ERROR,
        },
    }
}

fn completion_status<T>(claim: &mut Option<T>, result: io::Result<i32>) -> i32 {
    match result {
        Ok(code) => {
            *claim = None;
            code
        }
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
            *claim = None;
            RETIRED
        }
        Err(error) => status(Err(error)),
    }
}

pub(super) fn channel(options: &GnVpnOptions) -> io::Result<(GnVpn, Box<dyn VpnProvider + Send>)> {
    let maximum = NonZeroU16::new(options.maximum_packet).ok_or(io::ErrorKind::InvalidInput)?;
    match options.packet_source {
        1 => {
            let ingress =
                NonZeroU16::new(options.ingress_packets).ok_or(io::ErrorKind::InvalidInput)?;
            let (controller, provider) = application::channel(maximum, ingress)?;
            Ok((
                GnVpn::new(Source::Packets(controller), usize::from(maximum.get())),
                Box::new(provider),
            ))
        }
        #[cfg(unix)]
        2 if options.ingress_packets == 0 => {
            let (controller, provider) = application::descriptor::channel(maximum)?;
            Ok((
                GnVpn::new(Source::Descriptor(controller), 0),
                Box::new(provider),
            ))
        }
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

fn remaining_ms(deadline: Instant) -> u32 {
    let micros = deadline
        .saturating_duration_since(Instant::now())
        .as_micros();
    u32::try_from(micros.div_ceil(1000)).unwrap_or(u32::MAX)
}

fn diagnostic(detail: &str) -> io::Error {
    if detail.is_empty() {
        io::Error::other("application VPN operation failed")
    } else {
        io::Error::other(detail.to_owned())
    }
}
