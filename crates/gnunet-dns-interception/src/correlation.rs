//! Bounded ordinary DNS question correlation, independent of native authority.
use crate::query::{bounded_header, query_header};
use gnunet_dns::{Arena, HEADER_LEN, Header, Limits, MAX_WIRE_NAME_LENGTH, Reader};
use gnunet_types::Error;

#[derive(Clone, Copy)]
struct Message<'i> {
    wire: &'i [u8],
    header: Header,
}

impl<'i> Message<'i> {
    fn query(wire: &'i [u8]) -> Result<Self, Error> {
        Ok(Self {
            wire,
            header: query_header(wire)?,
        })
    }

    fn bounded(wire: &'i [u8]) -> Result<Self, Error> {
        Ok(Self {
            wire,
            header: bounded_header(wire)?,
        })
    }

    fn reader(self) -> Result<Reader<'i>, Error> {
        Reader::at(self.wire, HEADER_LEN, self.wire.len(), Limits::DNS)
    }

    fn record_count(self) -> Result<usize, Error> {
        let counts = self.header.counts;
        let records = [counts.answers, counts.authority, counts.additional]
            .into_iter()
            .try_fold(0usize, |sum, n| sum.checked_add(usize::from(n)))
            .ok_or(Error::Overflow)?;
        let minimum = usize::from(counts.queries)
            .checked_mul(5)
            .and_then(|n| records.checked_mul(11).and_then(|r| n.checked_add(r)))
            .and_then(|n| n.checked_add(HEADER_LEN))
            .ok_or(Error::Overflow)?;
        if minimum > self.wire.len() {
            return Err(Error::Truncated);
        }
        Ok(records)
    }

    fn finish(self, mut reader: Reader<'i>, records: usize) -> Result<(), Error> {
        for _ in 0..records {
            reader.skip_opaque_record()?;
        }
        if reader.position() != self.wire.len() {
            return Err(Error::Malformed);
        }
        Ok(())
    }
}

/// Validate a question-bearing DNS query before an explicit native exchange.
/// Parses every question and record-owner name, checks section/RDLEN framing
/// and the exact packet end without allocating. Record data remains opaque.
/// This is ordinary DNS validation, not mDNS, DNSSEC or source authentication.
///
/// # Errors
/// Refuses responses, empty question sections, oversized or malformed messages,
/// truncated sections, trailing bytes and exhausted bounded parser work.
pub fn validate_questioned_query(bytes: &[u8]) -> Result<(), Error> {
    let message = Message::query(bytes)?;
    if message.header.counts.queries == 0 {
        return Err(Error::Unsupported);
    }
    let records = message.record_count()?;
    let mut reader = message.reader()?;
    for _ in 0..message.header.counts.queries {
        reader.skip_query()?;
    }
    message.finish(reader, records)
}

/// Match a reply to an original question-bearing ordinary DNS query.
/// Requires the original ID, opcode and every name/type/class, comparing DNS
/// names without ASCII case sensitivity. A zero-question reply is refused even
/// for protocol errors; no native sender, request or output authority is granted.
/// Checks section framing for each matching message. Record data and DNSSEC remain
/// outside this correlation check.
///
/// # Errors
/// Returns malformed question and matching message framing errors. Unrelated
/// or zero-question replies return `Ok(false)`.
pub fn questioned_reply_matches(query: &[u8], reply: &[u8]) -> Result<bool, Error> {
    correlate(
        Message::query(query)?,
        Message::bounded(reply)?,
        Check::Pair,
    )
}

/// Correlate a complete DNS gateway reply, allowing a zero-question error.
///
/// The original query must already have passed `validate_questioned_query`.
/// A match checks the original ID and opcode, all response framing, and every
/// question if present. Native sender authority and DNSSEC remain separate.
///
/// # Errors
/// Refuses oversized bodies and malformed framing of an otherwise matching reply.
pub fn gateway_reply_matches(query: &[u8], reply: &[u8]) -> Result<bool, Error> {
    correlate(
        Message::query(query)?,
        Message::bounded(reply)?,
        Check::Reply,
    )
}

/// Correlate a DNS response header and questions without reading its records.
///
/// A truncated UDP response can omit parts of its record sections. Use this
/// check to select a TCP retry; validate framing before delivering any response.
/// As with the gateway's full resolver correlation, a zero-question error with
/// the original ID and opcode can match. Native sender authority is separate.
///
/// # Errors
/// Refuses oversized bodies, malformed DNS headers and invalid question framing.
pub fn response_matches_questions(query: &[u8], reply: &[u8]) -> Result<bool, Error> {
    correlate(
        Message::query(query)?,
        Message::bounded(reply)?,
        Check::Questions,
    )
}

/// The internal owner applies its own payload limit after correlating the reply.
pub(crate) fn questions_match(query: &[u8], answer: &[u8]) -> Result<bool, Error> {
    let query = Message {
        wire: query,
        header: Header::decode(query)?,
    };
    let reply = Message {
        wire: answer,
        header: Header::decode(answer)?,
    };
    correlate(query, reply, Check::Questions)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Check {
    Questions,
    Reply,
    Pair,
}

fn correlate(query: Message<'_>, reply: Message<'_>, check: Check) -> Result<bool, Error> {
    let a = query.header;
    let b = reply.header;
    if a.id != b.id || !b.flags.query_or_response() || a.flags.opcode() != b.flags.opcode() {
        return Ok(false);
    }
    if b.counts.queries == 0 {
        if check == Check::Pair {
            return Ok(false);
        }
        if b.flags.return_code() != 0 {
            if check == Check::Reply {
                reply.finish(reply.reader()?, reply.record_count()?)?;
            }
            return Ok(true);
        }
    }

    let questions = usize::from(a.counts.queries);
    let maximum_queries = query.wire.len().saturating_sub(HEADER_LEN) / 5;
    if a.counts.queries != b.counts.queries || questions > maximum_queries {
        return Ok(false);
    }

    let mut qa = query.reader()?;
    let mut qb = reply.reader()?;
    let mut left = [0; MAX_WIRE_NAME_LENGTH];
    let mut right = [0; MAX_WIRE_NAME_LENGTH];
    for _ in 0..questions {
        let a = qa.query_borrowed(&mut Arena::new(&mut left))?;
        let b = qb.query_borrowed(&mut Arena::new(&mut right))?;
        if a.kind != b.kind
            || a.class != b.class
            || !a.name.wire().eq_ignore_ascii_case(b.name.wire())
        {
            return Ok(false);
        }
    }
    // The readers already charged and validated the question section. Continue
    // with the same work counters instead of parsing the questions again.
    if check == Check::Pair {
        query.finish(qa, query.record_count()?)?;
    }
    if check != Check::Questions {
        reply.finish(qb, reply.record_count()?)?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUERY: [u8; 29] =
        *b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03org\x00\x00\x01\x00\x01";

    fn answer() -> [u8; 29] {
        let mut answer = QUERY;
        answer[2] |= 0x80;
        answer
    }

    #[test]
    fn ordinary_correlation_requires_id_opcode_and_each_original_question() {
        let mut matching = answer();
        matching[13..20].make_ascii_uppercase();
        assert_eq!(questioned_reply_matches(&QUERY, &matching), Ok(true));
        for (at, value) in [(0, 0), (2, 0x89), (13, b'x'), (26, 28), (28, 3)] {
            let mut unrelated = answer();
            unrelated[at] = value;
            assert_eq!(questioned_reply_matches(&QUERY, &unrelated), Ok(false));
        }
        assert_eq!(questioned_reply_matches(&QUERY, &QUERY), Ok(false));
        let mut malformed = answer();
        malformed[7] = 1;
        assert_eq!(
            questioned_reply_matches(&QUERY, &malformed),
            Err(Error::Truncated)
        );
        let mut error = [0; 12];
        error[..4].copy_from_slice(b"\x12\x34\x81\x03");
        assert_eq!(questioned_reply_matches(&QUERY, &error), Ok(false));
        assert_eq!(questions_match(&QUERY, &error), Ok(true));
    }

    #[test]
    fn compressed_questions_use_the_shared_semantic_name_parser() {
        let mut query = [0; 46];
        query[..29].copy_from_slice(&QUERY);
        query[29..].copy_from_slice(&QUERY[12..]);
        query[5] = 2;
        let mut reply = [0; 35];
        reply[..29].copy_from_slice(&answer());
        reply[5] = 2;
        reply[29..].copy_from_slice(b"\xc0\x0c\x00\x01\x00\x01");
        assert_eq!(questioned_reply_matches(&query, &reply), Ok(true));
        reply[30] = 29;
        assert!(questioned_reply_matches(&query, &reply).is_err());
    }

    #[test]
    fn question_only_matching_leaves_wire_extent_checks_to_the_caller() {
        let mut truncated = answer();
        truncated[2] |= 2;
        truncated[7] = 1;
        assert_eq!(response_matches_questions(&QUERY, &truncated), Ok(true));
        assert_eq!(
            gateway_reply_matches(&QUERY, &truncated),
            Err(Error::Truncated)
        );
        assert_eq!(
            questioned_reply_matches(&QUERY, &truncated),
            Err(Error::Truncated)
        );

        let error_reply = b"\x12\x34\x81\x03\0\0\0\0\0\0\0\0";
        assert_eq!(gateway_reply_matches(&QUERY, error_reply), Ok(true));
        assert_eq!(questioned_reply_matches(&QUERY, error_reply), Ok(false));
        let mut with_tail = [0; 30];
        with_tail[..QUERY.len()].copy_from_slice(&QUERY);
        assert_eq!(
            questioned_reply_matches(&with_tail, &answer()),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn original_query_checks_sections_extents_and_query_role_without_allocating() {
        assert_eq!(validate_questioned_query(&QUERY), Ok(()));
        assert_eq!(validate_questioned_query(&answer()), Err(Error::Malformed));
        assert_eq!(validate_questioned_query(&[0; 12]), Err(Error::Unsupported));
        assert_eq!(
            validate_questioned_query(&QUERY[..28]),
            Err(Error::Truncated)
        );
        let mut additional = [0; 40];
        additional[..29].copy_from_slice(&QUERY);
        additional[11] = 1;
        additional[29..].copy_from_slice(b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00");
        assert_eq!(validate_questioned_query(&additional), Ok(()));
        additional[39] = 1;
        assert_eq!(
            validate_questioned_query(&additional),
            Err(Error::Truncated)
        );
        let mut trailing = [0; 30];
        trailing[..29].copy_from_slice(&QUERY);
        assert_eq!(validate_questioned_query(&trailing), Err(Error::Malformed));
        let mut looped = QUERY;
        looped[12..14].copy_from_slice(b"\xc0\x0c");
        assert!(validate_questioned_query(&looped).is_err());
    }
}
