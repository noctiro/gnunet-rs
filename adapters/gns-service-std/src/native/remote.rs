//! Shared DHT GETs, with one receive mailbox and exact STOP retirement.

use super::{
    Error, RemoteEnd, RemoteReport, Report, dht,
    requests::{self, Deadline, Queue, Request, Requests},
};
use crate::{Bounds, Close, Shared, Value};
use gnunet_types::Error as Fault;
use gnunet_wire::official::OwnedFrame;
use std::{
    cell::RefCell,
    future::Future,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, Waker},
};
use tokio::time::{Instant, Sleep};

pub(super) type SharedRemote<'id> = Rc<RefCell<State<'id>>>;
pub(super) type Token<'id> = requests::Token<dht::GetId<'id>>;

enum Phase<'id> {
    Active,
    Stopping,
    Ended(RemoteEnd<'id>),
}

struct Row<'id> {
    get: dht::GetId<'id>,
    epoch: Option<dht::Epoch<'id>>,
    cancellation: Option<dht::Cancel>,
    candidates: u64,
    hard: Instant,
    phase: Phase<'id>,
    close_error: Option<Fault>,
    wake: Option<Waker>,
}

impl<'id> Request for Row<'id> {
    type Id = dht::GetId<'id>;

    fn id(&self) -> Self::Id {
        self.get
    }

    fn serial(id: Self::Id) -> u64 {
        id.diagnostic()
    }

    fn deadline(&self) -> Option<Deadline> {
        let queue = match self.phase {
            Phase::Active => Queue::Active,
            Phase::Stopping => Queue::Retiring,
            Phase::Ended(_) => return None,
        };
        Some(Deadline {
            queue,
            at: self.hard,
        })
    }
}

impl<'id> Row<'id> {
    fn finish(&mut self, end: RemoteEnd<'id>) {
        if !matches!(self.phase, Phase::Ended(_)) {
            self.phase = Phase::Ended(end);
        }
        if let Some(wake) = self.wake.take() {
            wake.wake();
        }
    }
}

struct Mailbox<'id> {
    owner: Token<'id>,
    candidate: Result<OwnedFrame, Fault>,
}

pub(super) struct State<'id> {
    client: dht::Client<'id>,
    rows: Requests<Row<'id>>,
    mailbox: Option<Mailbox<'id>>,
    pending: Option<Error<'id>>,
    suspended: bool,
    closed: bool,
    pub(super) close_report: Option<(dht::Epoch<'id>, dht::Snapshot)>,
    maximum_block: usize,
    alarm: Option<Pin<Box<Sleep>>>,
}

impl<'id> State<'id> {
    pub(super) fn new(
        client: dht::Client<'id>,
        capacity: usize,
        maximum_block: usize,
    ) -> Result<Self, Fault> {
        Ok(Self {
            client,
            rows: Requests::new(capacity)?,
            mailbox: None,
            pending: None,
            suspended: false,
            closed: false,
            close_report: None,
            maximum_block,
            alarm: None,
        })
    }

    pub(super) fn admit(
        &mut self,
        key: &[u8; 64],
        bounds: Bounds,
    ) -> Result<Token<'id>, Error<'id>> {
        super::guard(bounds)?;
        if self.closed {
            return Err(Fault::Closed.into());
        }
        if self.suspended {
            return Err(Fault::NotReady.into());
        }
        self.rows.admit(|| {
            super::guard(bounds)?;
            let get = self.client.get(dht::Get {
                key,
                block_type: gnunet_block::BlockType::GNS_NAMERECORD.0,
                options: u32::from(
                    gnunet_wire::official::dht::RouteOptions::DEMULTIPLEX_EVERYWHERE.bits(),
                ),
                replication: 10,
                extended_query: &[],
            })?;
            Ok(Row {
                get,
                epoch: None,
                cancellation: None,
                candidates: 0,
                hard: bounds.hard(),
                phase: Phase::Active,
                close_error: None,
                wake: None,
            })
        })
    }

    fn observe(&mut self, event: dht::Progress<'id>) -> Option<Error<'id>> {
        match event {
            dht::Progress::Inbound(received) => {
                let dht::Event::Result { get, .. } = *received.event() else {
                    return None;
                };
                let token = self.rows.find(get)?;
                let maximum_block = self.maximum_block;
                self.rows
                    .change(token, |row| {
                        if matches!(row.phase, Phase::Active) {
                            row.epoch = Some(received.epoch());
                            debug_assert!(self.mailbox.is_none());
                            self.mailbox = Some(Mailbox {
                                owner: token,
                                candidate: candidate(received.into_frame(), maximum_block),
                            });
                            if let Some(wake) = row.wake.take() {
                                wake.wake();
                            }
                        }
                    })
                    .err()
                    .map(Error::from)
            }
            dht::Progress::Written {
                epoch,
                action: dht::Action::Get(get),
            } => {
                let token = self.rows.find(get)?;
                self.rows
                    .change(token, |row| row.epoch = Some(epoch))
                    .err()
                    .map(Error::from)
            }
            dht::Progress::Written {
                epoch,
                action: dht::Action::Stop(get),
            } => {
                let token = self.rows.find(get)?;
                self.rows
                    .change(token, |row| {
                        if matches!(row.phase, Phase::Stopping) {
                            row.finish(RemoteEnd::StopWritten(epoch));
                        }
                    })
                    .err()
                    .map(Error::from)
            }
            dht::Progress::Lost {
                epoch,
                cause,
                retained,
            } => {
                while let Some((_, token)) = self.rows.first(Queue::Retiring) {
                    if let Err(error) = self
                        .rows
                        .change(token, |row| row.finish(RemoteEnd::SourceLost(epoch)))
                    {
                        return Some(error.into());
                    }
                }
                Some(Error::DhtLoss {
                    epoch,
                    cause,
                    retained,
                })
            }
            dht::Progress::ConnectRetry { error, .. } => Some(Error::Connect(error)),
            dht::Progress::Unavailable(error) => {
                self.suspended = true;
                Some(error.into())
            }
            dht::Progress::Closed => {
                self.mark_closed();
                None
            }
            _ => None,
        }
    }

    pub(super) fn native_guard(&mut self, cx: &mut Context<'_>) -> Option<Error<'id>> {
        if let Some(error) = self.pending.take() {
            return Some(error);
        }
        let Some((target, _)) = self.rows.first(Queue::Retiring) else {
            self.alarm = None;
            return None;
        };
        let alarm = self
            .alarm
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(target)));
        if alarm.deadline() != target {
            alarm.as_mut().reset(target);
        }
        let _ready = alarm.as_mut().poll(cx);
        // An unwritable STOP may keep its original MQ only until its hard bound.
        // Reconnect restores the other live read intents on a new MQ.
        if !self.closed && target <= Instant::now() && self.client.epoch().is_some() {
            match self.client.reconnect() {
                Ok(event) => return self.observe(event),
                Err(error) => {
                    self.suspended = true;
                    return Some(error.into());
                }
            }
        }
        None
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Shared<Error<'id>>> {
        if let Some(error) = self.pending.take() {
            return Poll::Ready(Shared::Failed(error));
        }
        if self.suspended || self.closed {
            return Poll::Pending;
        }
        if let Some(error) = self.native_guard(cx) {
            return Poll::Ready(Shared::Failed(error));
        }
        // Backpressure keeps the first result until its own operation consumes it.
        if self.mailbox.is_some() {
            return Poll::Pending;
        }
        let hard = [Queue::Active, Queue::Retiring]
            .into_iter()
            .filter_map(|queue| self.rows.first(queue).map(|(at, _)| at))
            .min();
        let Some(hard) = hard else {
            return Poll::Pending;
        };
        let event = match self.client.poll_with_input(cx, Some(hard), true) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(event) => event,
        };
        match event {
            Err(error) => {
                // Report the primary error separately from the actual old-MQ loss.
                if self.client.epoch().is_some() {
                    self.pending = match self.client.reconnect() {
                        Ok(event) => self.observe(event),
                        Err(other) => Some(other.into()),
                    };
                }
                self.suspended = true;
                Poll::Ready(Shared::Failed(error.into()))
            }
            Ok(event) => {
                let recovered = matches!(&event, dht::Progress::Connected(_));
                match self.observe(event) {
                    Some(error) => Poll::Ready(Shared::Failed(error)),
                    None if recovered => Poll::Ready(Shared::Recovered),
                    None => Poll::Ready(Shared::Activity),
                }
            }
        }
    }

    pub(super) fn value(
        &mut self,
        token: Token<'id>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Value, Error<'id>>> {
        match self.rows.change(token, |row| {
            super::watch(&mut row.wake, cx);
            let entry = self.mailbox.take_if(|entry| entry.owner == token)?;
            if entry.candidate.is_ok() {
                row.candidates = row.candidates.saturating_add(1);
            }
            Some(entry.candidate.map(Value::Block).map_err(Error::from))
        }) {
            Ok(Some(value)) => Poll::Ready(value),
            Ok(None) => Poll::Pending,
            Err(error) => Poll::Ready(Err(error.into())),
        }
    }

    pub(super) fn cancel(&mut self, token: Token<'id>) -> Option<Error<'id>> {
        let get = match self.rows.change(token, |row| {
            if let Some(entry) = self.mailbox.take_if(|entry| entry.owner == token) {
                row.close_error = entry.candidate.err();
            }
            if matches!(row.phase, Phase::Active) {
                row.phase = Phase::Stopping;
                Some(row.get)
            } else {
                None
            }
        }) {
            Ok(Some(get)) => get,
            Ok(None) => return None,
            Err(error) => return Some(error.into()),
        };
        match self.client.stop(get) {
            Ok(cancel) => self
                .rows
                .change(token, |row| {
                    row.cancellation = Some(cancel);
                    if cancel == dht::Cancel::BeforeIssue {
                        row.finish(RemoteEnd::BeforeIssue);
                    }
                })
                .err()
                .map(Error::from),
            Err(error) => {
                // A broken owner must not reconstruct this canceled GET on reconnect.
                self.close();
                Some(error.into())
            }
        }
    }

    pub(super) fn retired(
        &mut self,
        token: Token<'id>,
        cx: &mut Context<'_>,
    ) -> Poll<Close<Report<'id>, Error<'id>>> {
        let end = match self.rows.change(token, |row| {
            super::watch(&mut row.wake, cx);
            if let Some(error) = row.close_error.take() {
                return Err(error);
            }
            Ok(match row.phase {
                Phase::Ended(end) => Some(end),
                _ => None,
            })
        }) {
            Ok(Ok(Some(end))) => end,
            Ok(Ok(None)) => return Poll::Pending,
            Ok(Err(error)) | Err(error) => return Poll::Ready(Close::Failed(error.into())),
        };
        let _discarded = self.mailbox.take_if(|entry| entry.owner == token);
        match self.rows.remove(token) {
            Ok(row) => Poll::Ready(Close::Closed(Report::Remote(RemoteReport {
                get: row.get,
                epoch: row.epoch,
                cancellation: row.cancellation,
                end: Some(end),
                candidates: row.candidates,
            }))),
            Err(error) => Poll::Ready(Close::Failed(error.into())),
        }
    }

    fn mark_closed(&mut self) {
        self.closed = true;
        self.alarm = None;
        self.rows
            .for_each(|row| row.finish(RemoteEnd::ProviderClosed));
    }

    pub(super) fn close(&mut self) {
        if !self.closed {
            if let Some(dht::Progress::Lost {
                epoch, retained, ..
            }) = self.client.close()
            {
                self.close_report = Some((epoch, retained));
            }
            self.mark_closed();
        }
    }

    pub(super) fn recover(&mut self) -> Result<(), Error<'id>> {
        if self.closed {
            return Err(Fault::Closed.into());
        }
        self.client.recover_ports()?;
        self.suspended = false;
        Ok(())
    }

    pub(super) fn retained(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn is_closed(&self) -> bool {
        self.closed && self.pending.is_none()
    }
}

fn candidate(mut frame: OwnedFrame, limit: usize) -> Result<OwnedFrame, Fault> {
    let len = dht::ipc::ResultMessage::decode(frame.bytes())?
        .payload
        .len();
    if len > limit {
        return Err(Fault::TooLarge);
    }
    let end = frame.len();
    // Keep the normal result allocation; compact frames carrying large paths or slack.
    let retained = limit.min(len + dht::ipc::RESULT_FIXED_LEN);
    frame.retain_range(end - len..end, retained)?;
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::{Fault, OwnedFrame, candidate, dht::ipc};
    use gnunet_types::AbsoluteTime;
    use gnunet_wire::official::dht::{PATH_ELEMENT_LEN, Path};

    fn result(payload: &[u8], path: Path<'_>) -> Result<OwnedFrame, Fault> {
        let result = ipc::ResultMessage {
            block_type: gnunet_block::BlockType::GNS_NAMERECORD.0,
            options: 0,
            put_path: path,
            get_path: Path::empty(),
            id: ipc::RequestId([1; 8]),
            expiration: AbsoluteTime::NEVER,
            key: &[2; 64],
            truncated_peer: None,
            payload,
        };
        let mut bytes = vec![0; result.encoded_len()?];
        result.encode(&mut bytes)?;
        Ok(OwnedFrame::new(bytes))
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Check real wire payload ownership and retained bytes"
    )]
    fn retains_plain_payload_in_place_and_compacts_path_metadata() -> Result<(), Fault> {
        let payload = [3; 1_024];
        let plain = result(&payload, Path::empty())?;
        let address = plain[ipc::RESULT_FIXED_LEN..].as_ptr();
        let compact = candidate(plain, 2_048)?;
        assert_eq!(compact.bytes(), payload);
        assert_eq!(
            compact.as_ptr(),
            address,
            "normal result keeps the receive allocation"
        );

        let path = [0x44; 4 * PATH_ELEMENT_LEN];
        let block = candidate(result(&payload, Path::new(&path)?)?, 2_048)?;
        assert_eq!(block.bytes(), payload);
        assert_eq!(
            block.retained_bytes(),
            payload.len(),
            "discarded path must not occupy the cache budget"
        );
        assert!(matches!(
            candidate(result(&payload, Path::empty())?, payload.len() - 1),
            Err(Fault::TooLarge)
        ));
        Ok(())
    }
}
