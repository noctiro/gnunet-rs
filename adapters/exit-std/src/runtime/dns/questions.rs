//! Match EXIT DNS replies against a validated question section.

use gnunet_dns::{Arena, HEADER_LEN, Header, Limits, MAX_WIRE_NAME_LENGTH, Reader};
use gnunet_resources::try_reserve_bounded;
use gnunet_types::Error;

enum QuestionBytes {
    Wire { end: usize },
    Expanded(Vec<u8>),
}

pub(super) struct Questions {
    header: Header,
    bytes: QuestionBytes,
}

fn reader(wire: &[u8], count: u16) -> Result<Reader<'_>, Error> {
    let maximum_work = wire
        .len()
        .checked_mul(8)
        .and_then(|n| n.checked_add(4096))
        .ok_or(Error::Overflow)?;
    Reader::at(
        wire,
        HEADER_LEN,
        wire.len(),
        Limits {
            maximum_queries: usize::from(count),
            maximum_records: 0,
            maximum_work,
            maximum_text_input_bytes: 0,
            ..Limits::DNS
        },
    )
}

impl Questions {
    pub(super) fn new(wire: &[u8], maximum: usize) -> Result<Self, Error> {
        let header = Header::decode(wire)?;
        let count = header.counts.queries;
        if usize::from(count) > maximum {
            return Err(Error::Capacity);
        }
        let limit = usize::from(count)
            .checked_mul(MAX_WIRE_NAME_LENGTH + 4)
            .ok_or(Error::Overflow)?;
        let mut reader = reader(wire, count)?;
        let mut expanded = Vec::new();
        let mut scratch = [0; MAX_WIRE_NAME_LENGTH];
        for _ in 0..count {
            let start = reader.position();
            let mut arena = Arena::new(&mut scratch);
            let q = reader.query_borrowed(&mut arena)?;
            let prefix = if expanded.is_empty() {
                // A pointer-only name can borrow its target without arena storage.
                if wire[start..reader.position()].starts_with(q.name.wire()) {
                    continue;
                }
                // A compression pointer makes these question bytes dependent
                // on their original packet. Preserve the preceding plain prefix.
                &wire[HEADER_LEN..start]
            } else {
                &[]
            };
            try_reserve_bounded(&mut expanded, limit, prefix.len() + q.encoded_len())?;
            expanded.extend_from_slice(prefix);
            expanded.extend_from_slice(q.name.wire());
            expanded.extend_from_slice(&q.kind.0.to_be_bytes());
            expanded.extend_from_slice(&q.class.to_be_bytes());
        }
        let bytes = if expanded.is_empty() {
            QuestionBytes::Wire {
                end: reader.position(),
            }
        } else {
            QuestionBytes::Expanded(expanded)
        };
        Ok(Self { header, bytes })
    }

    // The caller supplies the same immutable query used to prepare this job.
    pub(super) fn matches_reply(&self, query: &[u8], reply: &[u8]) -> Result<bool, Error> {
        let sent = self.header;
        let received = Header::decode(reply)?;
        if sent.id != received.id
            || !received.flags.query_or_response()
            || sent.flags.opcode() != received.flags.opcode()
            || sent.counts.queries != received.counts.queries
        {
            return Ok(false);
        }
        let mut expected = match &self.bytes {
            QuestionBytes::Wire { end } => query.get(HEADER_LEN..*end).ok_or(Error::Stale)?,
            QuestionBytes::Expanded(bytes) => bytes.as_slice(),
        };
        // Both representations contain only validated, uncompressed questions.
        if reply[HEADER_LEN..].starts_with(expected) {
            return Ok(true);
        }
        let mut received = reader(reply, sent.counts.queries)?;
        let mut scratch = [0; MAX_WIRE_NAME_LENGTH];
        for _ in 0..sent.counts.queries {
            let q = received.query_borrowed(&mut Arena::new(&mut scratch))?;
            // Equal wire names end at the same root label, so the reply's
            // name length also identifies the expected type and class fields.
            let Some((question, tail)) = expected.split_at_checked(q.encoded_len()) else {
                return Ok(false);
            };
            let (name, fields) = question.split_at(q.name.wire_len());
            if fields[..2] != q.kind.0.to_be_bytes()
                || fields[2..] != q.class.to_be_bytes()
                || !name.eq_ignore_ascii_case(q.name.wire())
            {
                return Ok(false);
            }
            expected = tail;
        }
        Ok(expected.is_empty())
    }
}
