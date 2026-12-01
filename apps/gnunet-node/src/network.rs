use gnunet_node_host::{NetworkChangeNotifier, NetworkChanges, network_changes};
use gnunet_service_runtime::network_change::{RouteEvent, RouteMonitor};
use std::{
    io::{self, Write},
    task::{Context, Poll},
};

pub(super) struct Watch {
    route: Option<(RouteMonitor, NetworkChangeNotifier)>,
}

impl Watch {
    pub(super) fn start() -> io::Result<(Self, NetworkChanges)> {
        let (source, initial) = RouteMonitor::start()?;
        if let Some(event) = initial {
            route_diagnostic(&event);
            if matches!(event, RouteEvent::Unavailable(_)) {
                return Ok((Self { route: None }, NetworkChanges::default()));
            }
        }
        let (notifier, changes) = network_changes();
        Ok((
            Self {
                route: Some((source, notifier)),
            },
            changes,
        ))
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if let Some((source, notifier)) = &mut self.route
            && let Poll::Ready(result) = source.poll(cx)
        {
            let event = result?;
            notifier.notify();
            route_diagnostic(&event);
            if matches!(event, RouteEvent::Unavailable(_)) {
                self.route = None;
            } else {
                // The stop future stays pending, so arm the next wait.
                cx.waker().wake_by_ref();
            }
        }
        Ok(())
    }

    pub(super) fn close(&mut self) -> io::Result<()> {
        if let Some((source, _)) = &mut self.route {
            source.close()?;
        }
        self.route = None;
        Ok(())
    }
}

fn route_diagnostic(event: &RouteEvent) {
    let _reported = match event {
        RouteEvent::Changed => return,
        RouteEvent::Retrying(error) => writeln!(
            io::stderr().lock(),
            "gnunet-node: route notifications interrupted, retrying while timed scans continue: {error}"
        ),
        RouteEvent::Restored => writeln!(
            io::stderr().lock(),
            "gnunet-node: route notifications restored"
        ),
        RouteEvent::Unavailable(error) => writeln!(
            io::stderr().lock(),
            "gnunet-node: route notifications unavailable, retaining interface scan timers: {error}"
        ),
    };
}
