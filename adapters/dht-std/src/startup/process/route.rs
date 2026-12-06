//! Route notifications for the standalone direct-IP host.

#[cfg(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd"
))]
mod platform {
    use gnunet_program_host::reporting::Reporter;
    use gnunet_service_runtime::network_change::{
        self, NetworkChange, NetworkChanges, RouteEvent, RouteMonitor,
    };
    use std::{
        io,
        task::{Context, Poll},
    };

    #[derive(Default)]
    pub(in super::super) struct Routes(Option<(RouteMonitor, NetworkChange)>);

    impl Routes {
        pub(in super::super) fn start(
            enabled: bool,
            reports: &Reporter,
        ) -> io::Result<(Self, NetworkChanges)> {
            if !enabled {
                return Ok(Default::default());
            }
            let (source, initial) = RouteMonitor::start()?;
            if let Some(event) = initial {
                diagnose(reports, &event);
                if matches!(event, RouteEvent::Unavailable(_)) {
                    return Ok(Default::default());
                }
            }
            let (notifier, changes) = network_change::channel();
            Ok((Self(Some((source, notifier))), changes))
        }

        pub(in super::super) fn poll(
            &mut self,
            cx: &mut Context<'_>,
            reports: &Reporter,
        ) -> io::Result<()> {
            if let Some((source, notifier)) = &mut self.0
                && let Poll::Ready(result) = source.poll(cx)
            {
                let event = result?;
                notifier.notify();
                diagnose(reports, &event);
                if matches!(event, RouteEvent::Unavailable(_)) {
                    self.0 = None;
                } else {
                    cx.waker().wake_by_ref();
                }
            }
            Ok(())
        }

        pub(in super::super) fn close(&mut self) -> io::Result<()> {
            if let Some((source, _)) = &mut self.0 {
                source.close()?;
            }
            self.0 = None;
            Ok(())
        }
    }

    fn diagnose(reports: &Reporter, event: &RouteEvent) {
        match event {
            RouteEvent::Changed => {}
            RouteEvent::Retrying(error) => reports.warning(
                "dht.route.retry",
                format_args!("route notifications interrupted: {error}"),
            ),
            RouteEvent::Restored => reports.debug(
                "dht.route.restored",
                format_args!("route notifications restored"),
            ),
            RouteEvent::Unavailable(error) => reports.warning(
                "dht.route.unavailable",
                format_args!(
                    "route notifications unavailable; using timed interface scans: {error}"
                ),
            ),
        }
    }
}

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd"
)))]
mod platform {
    use gnunet_program_host::reporting::Reporter;
    use gnunet_service_runtime::network_change::NetworkChanges;
    use std::{io, task::Context};

    pub(in super::super) struct Routes;

    impl Routes {
        pub(in super::super) fn start(_: bool, _: &Reporter) -> io::Result<(Self, NetworkChanges)> {
            Ok((Self, NetworkChanges::default()))
        }

        pub(in super::super) fn poll(
            &mut self,
            _: &mut Context<'_>,
            _: &Reporter,
        ) -> io::Result<()> {
            Ok(())
        }

        pub(in super::super) fn close(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}

pub(super) use platform::Routes;
