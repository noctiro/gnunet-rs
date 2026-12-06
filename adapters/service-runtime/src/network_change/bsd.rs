//! Schedule a scan after a relevant macOS or FreeBSD routing notification.
#![forbid(unsafe_code)]

use crate::readiness::RegisteredIo;
use gnunet_native::network::route_notifications::{Event, Monitor, ReceiveBuffer};
use std::{
    io,
    task::{Context, Poll},
};

pub(super) struct Source {
    socket: RegisteredIo<Monitor>,
    receive: ReceiveBuffer,
}

impl Source {
    pub(super) fn subscribe() -> io::Result<Self> {
        let receive = ReceiveBuffer::new()?;
        let socket =
            RegisteredIo::from_descriptor(Monitor::subscribe()?).map_err(|(_, error)| error)?;
        Ok(Self { socket, receive })
    }

    pub(super) fn poll_receive(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        self.socket.poll_read_on(cx, |monitor| {
            Ok(match monitor.read(&mut self.receive)? {
                Event::AddressAdded
                | Event::AddressRemoved(_)
                | Event::InterfaceChanged
                | Event::InterfaceDeparted(_)
                | Event::DefaultRouteChanged => true,
                Event::Other => false,
            })
        })
    }
}
