//! Owns live HTTP streams and the receipts left by explicit shutdown.

use super::{Alarm, ConnectionCause, Event, Report};
use std::{
    cell::RefCell,
    collections::VecDeque,
    future::Future,
    io,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
};

type ConnectionFuture = Pin<Box<dyn Future<Output = Result<(), hyper::Error>>>>;

struct Connection {
    id: u64,
    alarm: Rc<RefCell<Alarm>>,
    future: ConnectionFuture,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.alarm.borrow().stop.request_stop();
    }
}

struct ShutdownReceipt {
    connection: u64,
    read_bytes: u64,
    written_bytes: u64,
    failure: Option<io::Error>,
}

impl ShutdownReceipt {
    fn into_event(self) -> Event {
        Event::ConnectionClosed {
            connection: self.connection,
            complete: false,
            read_bytes: self.read_bytes,
            written_bytes: self.written_bytes,
            cause: Some(
                self.failure
                    .map_or(ConnectionCause::Requested, ConnectionCause::Guard),
            ),
        }
    }
}

pub(super) struct Connections {
    active: Option<Active>,
    closed: VecDeque<ShutdownReceipt>,
}

struct Active {
    rows: Vec<Connection>,
    limit: usize,
    cursor: usize,
}

impl Connections {
    pub(super) fn new(limit: usize) -> io::Result<Self> {
        let mut rows = Vec::new();
        rows.try_reserve_exact(limit).map_err(io::Error::other)?;
        let mut closed = VecDeque::new();
        // Closing every admitted stream must not allocate. Only these narrow
        // receipts queue; full events are built one at a time for the caller.
        closed.try_reserve_exact(limit).map_err(io::Error::other)?;
        Ok(Self {
            active: Some(Active {
                rows,
                limit,
                cursor: 0,
            }),
            closed,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.active.as_ref().map_or(0, |active| active.rows.len())
    }

    pub(super) fn has_space(&self) -> bool {
        self.active.as_ref().is_some_and(Active::has_space)
    }

    pub(super) fn push(
        &mut self,
        id: u64,
        alarm: Rc<RefCell<Alarm>>,
        future: impl Future<Output = Result<(), hyper::Error>> + 'static,
    ) -> io::Result<()> {
        let active = self
            .active
            .as_mut()
            .filter(|active| active.has_space())
            .ok_or_else(|| io::Error::other("BCD connection admission unavailable"))?;
        active.rows.push(Connection {
            id,
            alarm,
            future: Box::pin(future),
        });
        Ok(())
    }

    pub(super) fn shutdown(&mut self, report: &mut Report) {
        let Some(active) = self.active.take() else {
            return;
        };
        for connection in active.rows {
            let mut alarm = connection.alarm.borrow_mut();
            report.cancelled_connections = report.cancelled_connections.saturating_add(1);
            report.read_bytes = report.read_bytes.saturating_add(alarm.read);
            report.written_bytes = report.written_bytes.saturating_add(alarm.written);
            self.closed.push_back(ShutdownReceipt {
                connection: connection.id,
                read_bytes: alarm.read,
                written_bytes: alarm.written,
                failure: alarm.failure.take(),
            });
        }
    }

    pub(super) fn next_shutdown(&mut self) -> Option<Event> {
        self.closed.pop_front().map(ShutdownReceipt::into_event)
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>, report: &mut Report) -> Poll<Event> {
        self.active
            .as_mut()
            .map_or(Poll::Pending, |active| active.poll(cx, report))
    }
}

impl Active {
    fn has_space(&self) -> bool {
        self.rows.len() < self.limit
    }

    fn poll(&mut self, cx: &mut Context<'_>, report: &mut Report) -> Poll<Event> {
        for _ in 0..self.rows.len() {
            self.cursor %= self.rows.len();
            let i = self.cursor;
            self.cursor += 1;
            let connection = &mut self.rows[i];
            let permitted = connection.alarm.borrow_mut().check(cx);
            let mut result = match permitted {
                Ok(()) => connection
                    .future
                    .as_mut()
                    .poll(cx)
                    .map(|r| r.map_err(ConnectionCause::Http)),
                Err(error) => Poll::Ready(Err(ConnectionCause::Guard(error))),
            };
            // A service can replace the head alarm with the whole/output cap
            // while its future is pending. Register it without polling I/O twice.
            if result.is_pending()
                && let Err(error) = connection.alarm.borrow_mut().check(cx)
            {
                result = Poll::Ready(Err(ConnectionCause::Guard(error)));
            }
            if let Poll::Ready(result) = result {
                let result = match connection.alarm.borrow_mut().failure.take() {
                    Some(error) => Err(ConnectionCause::Guard(error)),
                    None => result,
                };
                let complete = result.is_ok();
                let connection = self.rows.swap_remove(i);
                let alarm = connection.alarm.borrow();
                report.completed = report.completed.saturating_add(u64::from(complete));
                report.connection_errors = report
                    .connection_errors
                    .saturating_add(u64::from(!complete));
                report.read_bytes = report.read_bytes.saturating_add(alarm.read);
                report.written_bytes = report.written_bytes.saturating_add(alarm.written);
                return Poll::Ready(Event::ConnectionClosed {
                    connection: connection.id,
                    complete,
                    read_bytes: alarm.read,
                    written_bytes: alarm.written,
                    cause: result.err(),
                });
            }
        }
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::{Alarm, ConnectionCause, Connections, Event, Report};
    use crate::http::Limits;
    use gnunet_service_runtime::clock::SystemClock;
    use std::{cell::RefCell, future::pending, io, rc::Rc, sync::Arc};

    #[test]
    fn shutdown_preserves_original_connection_receipts() -> io::Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        let _runtime = runtime.enter();
        let mut connections = Connections::new(2)?;
        for (id, failure) in [
            (4, None),
            (7, Some(io::Error::from(io::ErrorKind::TimedOut))),
        ] {
            let mut alarm = Alarm::new(Arc::new(SystemClock), Limits::default())?;
            alarm.read = id * 3;
            alarm.written = id * 5;
            alarm.failure = failure;
            connections.push(id, Rc::new(RefCell::new(alarm)), pending())?;
        }

        let mut report = Report::default();
        connections.shutdown(&mut report);
        connections.shutdown(&mut report);
        assert_eq!(connections.len(), 0);
        assert!(!connections.has_space());
        assert_eq!(report.cancelled_connections, 2);
        assert_eq!((report.read_bytes, report.written_bytes), (33, 55));
        assert!(matches!(
            connections.next_shutdown(),
            Some(Event::ConnectionClosed {
                connection: 4,
                read_bytes: 12,
                written_bytes: 20,
                complete: false,
                cause: Some(ConnectionCause::Requested),
            })
        ));
        assert!(matches!(
            connections.next_shutdown(),
            Some(Event::ConnectionClosed {
                connection: 7, read_bytes: 21, written_bytes: 35, complete: false,
                cause: Some(ConnectionCause::Guard(error)),
            }) if error.kind() == io::ErrorKind::TimedOut
        ));
        assert!(connections.next_shutdown().is_none());
        Ok(())
    }
}
