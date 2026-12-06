//! Query admission, frozen output and exact native write progress.

use super::{Kind, Limits, Snapshot};
use gnunet_cadet::service::Client;
use gnunet_types::Error;

/// One actual original accepted-MQ query. No public constructor and no wire RID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Query<'id> {
    client: Client<'id>,
    serial: u64,
    kind: Kind,
}
impl<'id> Query<'id> {
    pub(crate) const fn new(client: Client<'id>, serial: u64, kind: Kind) -> Self {
        Self {
            client,
            serial,
            kind,
        }
    }
    /// Original actual accepted MQ generation.
    #[must_use]
    pub const fn client(self) -> Client<'id> {
        self.client
    }
    /// Local diagnostic operation serial, never encoded in a request/response.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.serial
    }
    /// Actual original decoded official query kind.
    #[must_use]
    pub const fn kind(self) -> Kind {
        self.kind
    }
}
/// One original immutable response frame, minted only by its actual query stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Output<'id> {
    query: Query<'id>,
    cursor: usize,
    length: usize,
    last: bool,
}
impl<'id> Output<'id> {
    /// Original query and actual MQ provenance.
    #[must_use]
    pub const fn query(self) -> Query<'id> {
        self.query
    }
    /// Whether this exact response is the matching END.
    #[must_use]
    pub const fn is_end(self) -> bool {
        self.last
    }
}
/// Actual original local output classification; END written is not a claim
/// that the remote inspector consumed it or performed application work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Terminal {
    /// Actual operation still owns work.
    Pending,
    /// Its actual matching END completed local writing.
    EndWritten,
    /// Physical stop occurred before matching END completed writing.
    Interrupted,
}
/// Immutable actual partial progress of an original query, including loss.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report<'id> {
    /// Exact original accepted-MQ query.
    pub query: Query<'id>,
    /// A real completed provider snapshot was bound to the query.
    pub snapshot: bool,
    /// Original nonterminal frames fully written locally.
    pub entries: u64,
    /// Actual positive native response bytes across partial/full writes.
    pub written_bytes: u64,
    /// Exact current original output, if any.
    pub pending: Option<Output<'id>>,
    /// Actual positive exposure of that pending original frame.
    pub exposed: bool,
    /// Actual local terminal state, never inferred from queue admission/EOF.
    pub terminal: Terminal,
}
/// Synchronous observations after committed original management effects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event<'id> {
    /// Actual query accepted; no snapshot or END was fabricated.
    Requested(Query<'id>),
    /// Original immutable record retained for actual output.
    Queued(Output<'id>),
    /// Actual positive write on this original frame, with committed report.
    Write {
        /// Exact original immutable record.
        output: Output<'id>,
        /// Positive bytes written by the actual syscall.
        bytes: usize,
        /// Actual complete-frame write fact.
        complete: bool,
        /// Committed exact-query progress.
        report: Report<'id>,
    },
    /// Original physical MQ stopped. Its matching Closed event retains the
    /// actual native cause; client/query identity joins these two observations.
    Stopped(Report<'id>),
}
pub(crate) struct Stream<'id>(State<'id>);

enum State<'id> {
    Idle(Option<Report<'id>>),
    Awaiting(Query<'id>),
    Sending(Transfer<'id>),
}

struct Transfer<'id> {
    query: Query<'id>,
    snapshot: Snapshot,
    entries: u64,
    cursor: usize,
    pending: Option<Pending<'id>>,
}

struct Pending<'id> {
    output: Output<'id>,
    written: usize,
}

impl<'id> Transfer<'id> {
    fn report(&self) -> Report<'id> {
        let in_frame = self.pending.as_ref().map_or(0, |p| p.written);
        // Both cursors together are bounded by the snapshot's wire length.
        Report {
            query: self.query,
            snapshot: true,
            entries: self.entries,
            written_bytes: (self.cursor + in_frame) as u64,
            pending: self.pending.as_ref().map(|p| p.output),
            exposed: in_frame != 0,
            terminal: Terminal::Pending,
        }
    }
}

impl<'id> Stream<'id> {
    pub(crate) fn new() -> Self {
        Self(State::Idle(None))
    }
    pub(crate) fn active(&self) -> bool {
        !matches!(self.0, State::Idle(_))
    }
    pub(crate) fn request(&mut self, query: Query<'id>) -> Result<(), Error> {
        if self.active() {
            return Err(Error::WouldBlock);
        }
        self.0 = State::Awaiting(query);
        Ok(())
    }
    pub(crate) fn awaiting(&self) -> Option<Query<'id>> {
        match self.0 {
            State::Awaiting(query) => Some(query),
            _ => None,
        }
    }
    pub(crate) fn bind(
        &mut self,
        query: Query<'id>,
        snapshot: Snapshot,
        limits: Limits,
    ) -> Result<(), Error> {
        if self.awaiting() != Some(query) || snapshot.kind() != query.kind {
            return Err(Error::StaleGeneration);
        }
        if snapshot.retained_bytes() > limits.snapshot_bytes || snapshot.records() > limits.records
        {
            return Err(Error::Capacity);
        }
        self.0 = State::Sending(Transfer {
            query,
            snapshot,
            entries: 0,
            cursor: 0,
            pending: None,
        });
        Ok(())
    }
    /// Offer one frozen frame to the native queue without taking it out of the
    /// snapshot. A refusing queue leaves the query ready at the same cursor.
    pub(crate) fn enqueue(
        &mut self,
        admit: impl FnOnce(Output<'id>, &[u8]) -> Result<(), Error>,
    ) -> Result<Option<Output<'id>>, Error> {
        let State::Sending(transfer) = &mut self.0 else {
            return Ok(None);
        };
        if transfer.pending.is_some() {
            return Ok(None);
        }
        let frame = transfer.snapshot.frame(transfer.cursor)?;
        let output = Output {
            query: transfer.query,
            cursor: transfer.cursor,
            length: frame.len(),
            last: transfer.cursor + frame.len() == transfer.snapshot.bytes(),
        };
        admit(output, frame)?;
        transfer.pending = Some(Pending { output, written: 0 });
        Ok(Some(output))
    }
    pub(crate) fn written(
        &mut self,
        output: Output<'id>,
        bytes: usize,
        complete: bool,
    ) -> Result<Report<'id>, Error> {
        let State::Sending(transfer) = &mut self.0 else {
            return Err(Error::StaleGeneration);
        };
        let pending = transfer
            .pending
            .as_mut()
            .filter(|p| p.output == output && bytes != 0)
            .ok_or(Error::StaleGeneration)?;
        let total = pending.written.checked_add(bytes).ok_or(Error::Overflow)?;
        if total > output.length || complete != (total == output.length) {
            return Err(Error::InvalidInput);
        }
        if !complete {
            pending.written = total;
            return Ok(transfer.report());
        }
        transfer.cursor += output.length;
        transfer.pending = None;
        if output.last {
            let mut report = transfer.report();
            report.terminal = Terminal::EndWritten;
            self.0 = State::Idle(Some(report));
            Ok(report)
        } else {
            // Nonterminal entries cannot exceed the bound on snapshot records.
            transfer.entries += 1;
            Ok(transfer.report())
        }
    }
    pub(crate) fn report(&self) -> Option<Report<'id>> {
        match &self.0 {
            State::Idle(last) => *last,
            State::Awaiting(query) => Some(Report {
                query: *query,
                snapshot: false,
                entries: 0,
                written_bytes: 0,
                pending: None,
                exposed: false,
                terminal: Terminal::Pending,
            }),
            State::Sending(transfer) => Some(transfer.report()),
        }
    }
    pub(crate) fn stopped(&self) -> Option<Report<'id>> {
        self.report().map(|mut r| {
            if r.terminal == Terminal::Pending {
                r.terminal = Terminal::Interrupted;
            }
            r
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::management::Directory;
    use gnunet_cadet::service as core;
    use gnunet_wire::official::cadet::Response;

    #[test]
    fn refused_admission_preserves_the_original_before_a_partial_write() -> Result<(), Error> {
        let mut instance = core::Instance::new();
        let mut clients = [core::ClientSlot::new()];
        let mut ports = [core::PortSlot::new()];
        let mut channels = [core::ChannelSlot::new()];
        let mut storage = [[0; 16]; 2];
        let mut messages = storage.each_mut().map(|b| core::MessageSlot::new(b));
        let mut service = core::Service::new(
            &mut instance,
            [0; 32],
            &mut clients,
            &mut ports,
            &mut channels,
            &mut messages,
            core::Limits {
                window: 1,
                loop_payload_bytes: 16,
                remote_payload_bytes: 16,
            },
        )?;
        let query = Query::new(service.attach()?, 1, Kind::Peers);
        let mut stream = Stream::new();
        stream.request(query)?;
        let limits = Limits::default();
        let capture = || {
            let mut directory = Directory::new([0; 32], limits)?;
            directory.known_peer([1; 32])?;
            directory.snapshot(query.kind())
        };
        let snapshot = capture()?;
        let wire_bytes = snapshot.bytes();
        assert!(snapshot.retained_bytes() > wire_bytes);
        assert_eq!(
            stream.bind(
                query,
                snapshot,
                Limits {
                    snapshot_bytes: wire_bytes,
                    ..limits
                }
            ),
            Err(Error::Capacity)
        );
        assert_eq!(stream.awaiting(), Some(query));
        stream.bind(query, capture()?, limits)?;

        let ready = stream.report().ok_or(Error::NotReady)?;
        let mut refused = None;
        assert_eq!(
            stream.enqueue(|output, frame| {
                refused = Some((output, frame.to_vec()));
                Err(Error::Capacity)
            }),
            Err(Error::Capacity)
        );
        assert_eq!(stream.report(), Some(ready));
        let (original, original_bytes) = refused.ok_or(Error::NotReady)?;
        let admitted = stream.enqueue(|output, frame| {
            assert_eq!(output, original);
            assert_eq!(frame, original_bytes);
            Ok(())
        })?;
        assert_eq!(admitted, Some(original));
        assert_eq!(stream.enqueue(|_, _| Err(Error::Conflict))?, None);

        let partial = stream.written(original, 1, false)?;
        assert_eq!(partial.written_bytes, 1);
        assert_eq!(partial.pending, Some(original));
        assert!(partial.exposed);
        assert_eq!(
            stream.stopped().ok_or(Error::NotReady)?.terminal,
            Terminal::Interrupted
        );
        let first = stream.written(original, original_bytes.len() - 1, true)?;
        assert_eq!(first.entries, 1);
        assert_eq!(first.pending, None);

        let end = stream
            .enqueue(|output, frame| {
                assert!(output.is_end());
                assert_eq!(Response::decode(frame)?, Response::PeersEnd);
                Ok(())
            })?
            .ok_or(Error::NotReady)?;
        assert_eq!(
            stream.written(original, 1, false),
            Err(Error::StaleGeneration)
        );
        let done = stream.written(end, gnunet_wire::official::HEADER_LEN, true)?;
        assert_eq!(done.written_bytes, wire_bytes as u64);
        assert_eq!(done.terminal, Terminal::EndWritten);
        assert!(!stream.active());
        assert_eq!(stream.stopped(), Some(done));
        Ok(())
    }
}
