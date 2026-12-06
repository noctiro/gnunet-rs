//! Bounded observation lines from one helper stdout pipe.
use gnunet_nat::address::parse_ipv4;
use gnunet_types::Error;
use std::{net::SocketAddrV4, ops::Range, time::Duration};
use tokio::time::Instant;

const MAX_LINE: usize = 32;

pub(super) struct Lines {
    bytes: [u8; 256],
    pending: Range<usize>,
    /// Only the trailing unterminated record has a deadline, even when
    /// complete records in front of it still await dispatch.
    deadline: Option<Instant>,
}

impl Lines {
    pub(super) fn new() -> Self {
        Self {
            bytes: [0; 256],
            pending: 0..0,
            deadline: None,
        }
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    pub(super) fn next(&mut self) -> Result<Option<SocketAddrV4>, Error> {
        let pending = &self.bytes[self.pending.clone()];
        let end = pending.iter().position(|&b| b == b'\n');
        if end.unwrap_or(pending.len()) > MAX_LINE {
            return Err(Error::TooLarge);
        }
        let Some(end) = end else { return Ok(None) };
        let address = parse_endpoint(&pending[..end])?;
        self.pending.start += end + 1;
        Ok(Some(address))
    }

    /// All complete records have been drained before another read.
    pub(super) fn writable(&mut self) -> &mut [u8] {
        if self.pending.start != 0 {
            self.bytes.copy_within(self.pending.clone(), 0);
            self.pending = 0..self.pending.len();
        }
        &mut self.bytes[self.pending.end..]
    }

    pub(super) fn received(
        &mut self,
        count: usize,
        now: Instant,
        lifetime: Duration,
    ) -> Result<(), Error> {
        if self.deadline.is_some_and(|due| now >= due) {
            return Err(Error::Deadline);
        }
        if count == 0 {
            return if self.pending.is_empty() {
                Ok(())
            } else {
                Err(Error::Truncated)
            };
        }
        let start = self.pending.end;
        self.pending.end += count;
        let new = &self.bytes[start..self.pending.end];
        if new.ends_with(b"\n") {
            self.deadline = None;
        } else if self.deadline.is_none() || new.contains(&b'\n') {
            self.deadline = Some(now.checked_add(lifetime).ok_or(Error::Overflow)?);
        }
        Ok(())
    }
}

fn parse_endpoint(line: &[u8]) -> Result<SocketAddrV4, Error> {
    let (ip, port) = if let Some(n) = line.iter().position(|&b| b == b':') {
        let value = &line[n + 1..];
        if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
            return Err(Error::Malformed);
        }
        let port = core::str::from_utf8(value)
            .map_err(|_| Error::Malformed)?
            .parse()
            .map_err(|_| Error::Malformed)?;
        (&line[..n], port)
    } else {
        (line, 0)
    };
    Ok(SocketAddrV4::new(parse_ipv4(ip)?.into(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIFETIME: Duration = Duration::from_secs(10);

    fn read(lines: &mut Lines, bytes: &[u8], now: Instant) -> Result<(), Error> {
        lines.writable()[..bytes.len()].copy_from_slice(bytes);
        lines.received(bytes.len(), now, LIFETIME)
    }

    #[test]
    fn buffered_prefix_keeps_its_first_deadline_across_dispatch_and_more_input() {
        let start = Instant::now();
        let second = start + Duration::from_secs(4);
        let mut lines = Lines::new();
        assert_eq!(read(&mut lines, b"192.0.", start), Ok(()));
        assert_eq!(lines.next(), Ok(None));
        assert_eq!(
            read(&mut lines, b"2.1:53\n192.0.2.2\n198.51.", second),
            Ok(())
        );
        let due = second + LIFETIME;
        assert_eq!(lines.deadline(), Some(due));
        assert_eq!(
            lines.next(),
            Ok(Some(SocketAddrV4::new([192, 0, 2, 1].into(), 53)))
        );
        assert_eq!(
            lines.next(),
            Ok(Some(SocketAddrV4::new([192, 0, 2, 2].into(), 0)))
        );
        assert_eq!(lines.next(), Ok(None));
        assert_eq!(
            read(&mut lines, b"100.", second + Duration::from_secs(9)),
            Ok(())
        );
        assert_eq!(lines.deadline(), Some(due));
        assert_eq!(read(&mut lines, b"1\n", due), Err(Error::Deadline));
    }

    #[test]
    fn complete_records_can_wait_for_dispatch_and_eof_rejects_only_unfinished_input() {
        let start = Instant::now();
        let mut lines = Lines::new();
        assert_eq!(read(&mut lines, b"192.0.", start), Ok(()));
        assert_eq!(
            read(
                &mut lines,
                b"2.3\n192.0.2.4\n",
                start + Duration::from_secs(9),
            ),
            Ok(())
        );
        assert_eq!(lines.deadline(), None);
        assert!(matches!(lines.next(), Ok(Some(_))));
        assert!(matches!(lines.next(), Ok(Some(_))));
        assert_eq!(lines.next(), Ok(None));
        assert_eq!(read(&mut lines, b"", start + LIFETIME), Ok(()));
        assert_eq!(read(&mut lines, b"192.", start + LIFETIME), Ok(()));
        assert_eq!(
            read(&mut lines, b"", start + LIFETIME),
            Err(Error::Truncated)
        );
    }
}
