//! Application-link progress and retirement on the original native stream.

#[cfg(test)]
mod tests;

use crate::{
    Host,
    application::{Applications, Dispatch},
    inc,
    io::Link,
};
use gnunet_types::Error;
use std::task::{Context, Poll};

pub(super) struct ClientLink {
    id: u64,
    link: Link,
    #[cfg(test)]
    polls: usize,
}

impl ClientLink {
    pub(super) fn new(id: u64, link: Link) -> Self {
        Self {
            id,
            link,
            #[cfg(test)]
            polls: 0,
        }
    }

    fn poll(
        &mut self,
        applications: &mut Applications,
        tolerant: bool,
        cx: &mut Context<'_>,
    ) -> Progress {
        #[cfg(test)]
        {
            self.polls += 1;
        }
        drive(&mut self.link, applications, self.id, tolerant, cx)
    }

    fn retire(mut self) {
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
        self.clients.begin(cx.waker());
        while let Some((slot, waker)) = self.clients.next_ready() {
            let Some(client) = self.clients.get_mut(slot) else {
                continue;
            };
            let id = client.id;
            let progress = if self.applications.alive(id) {
                client.poll(
                    &mut self.applications,
                    self.options.tolerant,
                    &mut Context::from_waker(&waker),
                )
            } else {
                Progress::Retire
            };
            match progress {
                Progress::Idle => {}
                Progress::Activity | Progress::Request => {
                    if matches!(progress, Progress::Request) {
                        inc(&mut self.report.requests);
                    }
                    self.clients.schedule(slot);
                    work = true;
                }
                Progress::Retire => {
                    if let Some(client) = self.clients.remove(slot) {
                        client.retire();
                    }
                    self.applications.remove(id);
                    self.accept.client_closed();
                    inc(&mut self.report.closed);
                    work = true;
                }
            }
        }
        self.clients.has_ready() || work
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
        Some(Ok(Dispatch::Handled)) => {
            link.release();
            return Progress::Request;
        }
        None | Some(Err(Error::WouldBlock)) => {}
        Some(Ok(Dispatch::Unknown)) if tolerant => {
            link.release();
            return Progress::Activity;
        }
        Some(Ok(Dispatch::Unknown) | Err(_)) => return Progress::Retire,
    }
    if work {
        Progress::Activity
    } else {
        Progress::Idle
    }
}
