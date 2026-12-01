//! Application-link progress and retirement on the original native stream.

pub(super) mod ready;
#[cfg(test)]
mod tests;

use crate::{Host, application::Applications, inc, io::Link, unknown_request};
use gnunet_types::Error;
use ready::Registration;
use std::task::{Context, Poll};

pub(super) struct ClientLink {
    registration: Registration,
    link: Link,
    #[cfg(test)]
    polls: usize,
}

impl ClientLink {
    pub(super) fn new(link: Link, registration: Registration) -> Self {
        Self {
            registration,
            link,
            #[cfg(test)]
            polls: 0,
        }
    }

    fn poll(&mut self, applications: &mut Applications, id: u64, tolerant: bool) -> Progress {
        #[cfg(test)]
        {
            self.polls += 1;
        }
        let waker = self.registration.waker();
        drive(
            &mut self.link,
            applications,
            id,
            tolerant,
            &mut Context::from_waker(&waker),
        )
    }

    fn retire(mut self) {
        drop(self.registration);
        self.link.retire();
    }
}

enum Progress {
    Idle,
    Activity,
    Request,
    Retire,
}

impl Host<'_> {
    pub(super) fn poll_clients(&mut self, cx: &mut Context<'_>) -> bool {
        let mut work = false;
        while let Some(id) = self.applications.ready().next() {
            let Some(client) = self.clients.get_mut(&id) else {
                continue;
            };
            let progress = if self.applications.alive(id) {
                client.poll(&mut self.applications, id, self.options.tolerant)
            } else {
                Progress::Retire
            };
            match progress {
                Progress::Idle => {}
                Progress::Activity | Progress::Request => {
                    if matches!(progress, Progress::Request) {
                        inc(&mut self.report.requests);
                    }
                    client.registration.schedule();
                    work = true;
                }
                Progress::Retire => {
                    if let Some(client) = self.clients.remove(&id) {
                        client.retire();
                    }
                    self.applications.remove(id);
                    self.accept.client_closed();
                    inc(&mut self.report.closed);
                    work = true;
                }
            }
        }
        self.applications.ready().finish(cx.waker()) || work
    }
}

fn drive(
    link: &mut Link,
    applications: &mut Applications,
    id: u64,
    tolerant: bool,
    cx: &mut Context<'_>,
) -> Progress {
    let mut work = false;
    if let Some(bytes) = applications.output(id)
        && link.capacity(bytes.len())
        && let Some(frame) = applications.take_output(id)
    {
        if link.enqueue_frame(frame).is_err() {
            return Progress::Retire;
        }
        work = true;
    }
    let tx = link.poll_tx(cx);
    let rx = link.poll_rx(cx);
    if matches!(tx, Poll::Ready(Err(_))) || matches!(rx, Poll::Ready(Err(_))) {
        return Progress::Retire;
    }
    work |= tx.is_ready() || rx.is_ready();
    // Backpressure keeps the original readable frame on this link.
    match link.with_frame_input(|input| applications.request(id, input)) {
        Some(Ok(())) => {
            link.release();
            return Progress::Request;
        }
        None | Some(Err(Error::WouldBlock)) => {}
        Some(Err(Error::Unsupported)) if tolerant && link.frame().is_some_and(unknown_request) => {
            link.release();
            return Progress::Activity;
        }
        Some(Err(_)) => return Progress::Retire,
    }
    if work {
        Progress::Activity
    } else {
        Progress::Idle
    }
}
