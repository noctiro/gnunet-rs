//! One original UDP bind with an explicit native address family.
use super::Failure;
use crate::route::Listener;
use gnunet_service_runtime::network::{
    BindAttemptError, SocketPolicy,
    listener_socket::{self, BindAddress},
};
#[cfg(windows)]
use std::os::windows::io::AsSocket;
use std::{io, net::UdpSocket};

pub(super) struct Bound {
    pub(super) socket: UdpSocket,
    pub(super) route: Listener,
}

impl Bound {
    pub(super) fn bind(
        route: BindAddress,
        policy: &SocketPolicy,
    ) -> Result<Self, BindAttemptError<Failure>> {
        let (socket, actual) = listener_socket::udp(route, policy)
            .map_err(|error| BindAttemptError::<io::Error>::from(error).map(Failure::from))?;
        #[cfg(windows)]
        gnunet_native::network::suppress_udp_connection_resets(socket.as_socket())
            .map_err(|error| BindAttemptError::Failed(error.into()))?;
        let route = Listener::new(actual);
        Ok(Self { socket, route })
    }
}
