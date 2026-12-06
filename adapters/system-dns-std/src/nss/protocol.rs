//! Official RESOLVER frames on the NSS worker's stdin and stdout.
use super::super::{ANSWERS_PER_QUESTION, Answer, Question};
use gnunet_client::resolver::{
    Family, FamilyProfile, Query, REQUEST_LEN, RESPONSE_LEN, Reply, Request, Response, WireId,
    encode_response,
};
use gnunet_dns::{MAX_LABEL_LENGTH, MAX_NAME_LENGTH};
use gnunet_wire::official::Frame;
use std::{
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

// A worker handles one question. The parent observes both successful exit
// and EOF. All responses use the same fixed ID, including the final END.
const WORKER_ID: WireId = WireId([0; 4]);
pub(super) const MAX_QUERY_BYTES: usize = REQUEST_LEN + MAX_NAME_LENGTH + 2;
const IPV4_ANSWER_BYTES: usize = RESPONSE_LEN + Ipv4Addr::UNSPECIFIED.octets().len();
const IPV6_ANSWER_BYTES: usize = RESPONSE_LEN + Ipv6Addr::UNSPECIFIED.octets().len();
const NAME_ANSWER_BYTES: usize = RESPONSE_LEN + MAX_NAME_LENGTH + 1;
const MAX_REPLY_BYTES: usize = {
    let forward = ReplyShape::Forward(Family::Any).byte_limit();
    let reverse = ReplyShape::Reverse.byte_limit();
    if forward > reverse { forward } else { reverse }
};

pub(super) struct EncodedQuestion {
    bytes: [u8; MAX_QUERY_BYTES],
    size: usize,
    reply: ReplyShape,
}

impl EncodedQuestion {
    pub(super) fn new(question: Question<'_>) -> io::Result<Self> {
        let profile = native_family().map_err(wire_error)?;
        let request = match question {
            Question::A(name) => forward_question(Family::V4, name)?,
            Question::Aaaa(name) => forward_question(Family::V6, name)?,
            Question::Any(name) => forward_question(Family::Any, name)?,
            Question::Ptr(address) => Request::reverse(WORKER_ID, address),
        };
        let mut bytes = [0; MAX_QUERY_BYTES];
        let size = request.encode(profile, &mut bytes).map_err(wire_error)?;
        Ok(Self {
            bytes,
            size,
            reply: ReplyShape::for_query(request.query()),
        })
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes[..self.size]
    }

    pub(super) const fn reply(&self) -> ReplyShape {
        self.reply
    }
}

fn native_family() -> Result<FamilyProfile, gnunet_types::Error> {
    let (inet, inet6) = gnunet_native::addresses::internet_address_families();
    FamilyProfile::new(inet, inet6)
}

fn forward_question(family: Family, name: &str) -> io::Result<Request<'_>> {
    let name = validate_query_name(name.as_bytes())?;
    Request::forward(WORKER_ID, family, name.as_bytes()).map_err(wire_error)
}

pub(super) struct DecodedQuestion<'a> {
    pub(super) question: Question<'a>,
    pub(super) reply: ReplyShape,
}

pub(super) fn read_question(bytes: &[u8]) -> io::Result<DecodedQuestion<'_>> {
    if bytes.len() > MAX_QUERY_BYTES {
        return Err(invalid("NSS question exceeds its byte limit"));
    }
    let profile = native_family().map_err(wire_error)?;
    let frame = Frame::decode(bytes).map_err(wire_error)?;
    let request = Request::decode(frame, profile).map_err(wire_error)?;
    if request.id() != WORKER_ID {
        return Err(invalid("unexpected NSS question ID"));
    }
    let query = request.query();
    let question = match query {
        Query::Forward { family, hostname } => {
            let name = validate_query_name(hostname)?;
            match family {
                Family::V4 => Question::A(name),
                Family::V6 => Question::Aaaa(name),
                Family::Any => Question::Any(name),
            }
        }
        Query::Reverse(address) if request.raw_direction() == 1 => Question::Ptr(address),
        Query::Reverse(_) => return Err(invalid("unexpected NSS question direction")),
    };
    Ok(DecodedQuestion {
        question,
        reply: ReplyShape::for_query(query),
    })
}

/// Only forward lookups can supply multiple rows; one getnameinfo call yields
/// zero or one hostname regardless of the original address family.
#[derive(Clone, Copy)]
pub(super) enum ReplyShape {
    Forward(Family),
    Reverse,
}

impl ReplyShape {
    const fn for_query(query: Query<'_>) -> Self {
        match query {
            Query::Forward { family, .. } => Self::Forward(family),
            Query::Reverse(_) => Self::Reverse,
        }
    }

    pub(super) const fn answer_limit(self) -> usize {
        match self {
            Self::Forward(_) => ANSWERS_PER_QUESTION,
            Self::Reverse => 1,
        }
    }

    pub(super) const fn byte_limit(self) -> usize {
        let row = match self {
            Self::Forward(Family::V4) => IPV4_ANSWER_BYTES,
            Self::Forward(Family::V6 | Family::Any) => IPV6_ANSWER_BYTES,
            Self::Reverse => NAME_ANSWER_BYTES,
        };
        self.answer_limit() * row + RESPONSE_LEN
    }

    pub(super) fn write(self, mut output: impl Write, answers: &[Answer]) -> io::Result<()> {
        if answers.len() > self.answer_limit() {
            return Err(invalid("too many NSS answers"));
        }
        let mut bytes = [0; MAX_REPLY_BYTES];
        let limit = self.byte_limit();
        let mut remaining = &mut bytes[..limit];
        for answer in answers {
            let reply = match (self, answer) {
                (Self::Forward(Family::V4 | Family::Any), Answer::V4(address)) => {
                    Reply::Address(IpAddr::V4(*address))
                }
                (Self::Forward(Family::V6 | Family::Any), Answer::V6(address)) => {
                    Reply::Address(IpAddr::V6(*address))
                }
                (Self::Reverse, Answer::Name(name)) => {
                    Reply::Hostname(validate_name(name.as_bytes())?)
                }
                _ => return Err(invalid("answer does not match the NSS question")),
            };
            let size = encode_response(WORKER_ID, reply, remaining).map_err(wire_error)?;
            remaining = &mut remaining[size..];
        }
        let end = encode_response(WORKER_ID, Reply::End, remaining).map_err(wire_error)?;
        let size = limit - remaining.len() + end;
        output.write_all(&bytes[..size])?;
        output.flush()
    }

    pub(super) fn read(self, mut bytes: &[u8]) -> io::Result<Vec<Answer>> {
        if bytes.len() > self.byte_limit() {
            return Err(invalid("NSS reply exceeds its byte limit"));
        }
        let mut answers = Vec::new();
        loop {
            let (frame, remaining) = Frame::decode_prefix(bytes).map_err(wire_error)?;
            let response = Response::decode(frame).map_err(wire_error)?;
            if response.id() != WORKER_ID {
                return Err(invalid("unexpected NSS reply ID"));
            }
            if response.is_end() {
                return if remaining.is_empty() {
                    Ok(answers)
                } else {
                    Err(invalid("data follows the NSS END response"))
                };
            }
            if answers.len() == self.answer_limit() {
                return Err(invalid("too many NSS answers"));
            }
            let answer = match self {
                Self::Forward(family) => read_address(response, family)?,
                Self::Reverse => read_name(response)?,
            };
            answers.try_reserve(1).map_err(io::Error::other)?;
            answers.push(answer);
            bytes = remaining;
        }
    }
}

fn read_name(response: Response<'_>) -> io::Result<Answer> {
    let name = response
        .payload()
        .strip_suffix(b"\0")
        .ok_or_else(|| invalid("unterminated NSS name"))?;
    let text = std::str::from_utf8(validate_name(name)?)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let mut name = String::new();
    name.try_reserve_exact(text.len())
        .map_err(io::Error::other)?;
    name.push_str(text);
    Ok(Answer::Name(name))
}

fn read_address(response: Response<'_>, family: Family) -> io::Result<Answer> {
    let address = response
        .address()
        .map_err(wire_error)?
        .filter(|address| family.accepts(*address))
        .ok_or_else(|| invalid("unexpected NSS address family"))?;
    match address {
        IpAddr::V4(address) => Ok(Answer::V4(address)),
        IpAddr::V6(address) => Answer::unscoped_ipv6(address.octets())
            .ok_or_else(|| invalid("scoped IPv6 address in NSS reply")),
    }
}

fn validate_query_name(bytes: &[u8]) -> io::Result<&str> {
    let labels = bytes.trim_suffix(b".");
    if bytes.is_empty()
        || labels.len() > MAX_NAME_LENGTH
        || bytes
            .iter()
            .any(|byte| !byte.is_ascii_graphic() || *byte == b'\\')
        || (!labels.is_empty()
            && labels
                .split(|byte| *byte == b'.')
                .any(|label| label.is_empty() || label.len() > MAX_LABEL_LENGTH))
    {
        return Err(invalid("invalid NSS question name"));
    }
    std::str::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn validate_name(bytes: &[u8]) -> io::Result<&[u8]> {
    if bytes.is_empty() || bytes.len() > MAX_NAME_LENGTH || bytes.contains(&0) {
        return Err(invalid("invalid NSS name length or terminator"));
    }
    Ok(bytes)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn wire_error(error: gnunet_types::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn questions_keep_search_policy_and_require_one_exact_frame() -> io::Result<()> {
        let brief = EncodedQuestion::new(Question::Any("host"))?;
        assert!(matches!(brief.reply(), ReplyShape::Forward(Family::Any)));
        let mut bytes = brief.bytes;
        let size = brief.size;
        assert!(matches!(
            read_question(&bytes[..size])?.question,
            Question::Any("host")
        ));
        assert!(read_question(&bytes[..size - 1]).is_err());
        assert!(read_question(&bytes[..size + 1]).is_err());
        bytes[REQUEST_LEN + 1] = 0;
        assert!(read_question(&bytes[..size]).is_err());

        let absolute = EncodedQuestion::new(Question::Aaaa("example.test."))?;
        assert!(matches!(
            read_question(absolute.bytes())?,
            DecodedQuestion {
                question: Question::Aaaa("example.test."),
                reply: ReplyShape::Forward(Family::V6),
            }
        ));
        let address = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let reverse = EncodedQuestion::new(Question::Ptr(address))?;
        assert!(matches!(reverse.reply(), ReplyShape::Reverse));
        assert!(matches!(
            read_question(reverse.bytes())?,
            DecodedQuestion {
                question: Question::Ptr(value),
                reply: ReplyShape::Reverse,
            } if value == address
        ));

        for name in ["", "a\\b", "a\0b", "a..b", "ünicode.test"] {
            assert!(EncodedQuestion::new(Question::A(name)).is_err());
        }
        Ok(())
    }

    #[test]
    fn accepts_only_one_complete_response_stream() -> io::Result<()> {
        let address = Ipv4Addr::new(192, 0, 2, 1);
        let v4 = ReplyShape::Forward(Family::V4);
        let mut bytes = Vec::new();
        v4.write(&mut bytes, &[Answer::V4(address)])?;
        assert!(v4.read(&bytes)?.as_slice() == [Answer::V4(address)]);
        assert!(ReplyShape::Forward(Family::V6).read(&bytes).is_err());
        assert!(v4.read(&bytes[..bytes.len() - RESPONSE_LEN]).is_err());
        bytes.push(0);
        assert!(v4.read(&bytes).is_err());

        bytes.clear();
        let mixed = [Answer::V6(Ipv6Addr::LOCALHOST), Answer::V4(address)];
        assert!(v4.write(&mut bytes, &mixed).is_err());
        assert!(bytes.is_empty());
        let dual = ReplyShape::Forward(Family::Any);
        dual.write(&mut bytes, &mixed)?;
        assert!(dual.read(&bytes)?.as_slice() == mixed);

        bytes.clear();
        v4.write(&mut bytes, &[])?;
        assert_eq!(bytes.len(), RESPONSE_LEN);
        assert!(v4.read(&bytes)?.is_empty());
        bytes[4] = 1;
        assert!(v4.read(&bytes).is_err());
        Ok(())
    }

    #[test]
    fn forward_byte_bound_accounts_for_address_family_and_end() -> io::Result<()> {
        let ipv4 = ReplyShape::Forward(Family::V4);
        let ipv6 = ReplyShape::Forward(Family::V6);
        let dual = ReplyShape::Forward(Family::Any);
        let mut bytes = Vec::new();
        let addresses = (0..32)
            .map(|index| Answer::V4(Ipv4Addr::new(192, 0, 2, index)))
            .collect::<Vec<_>>();
        ipv4.write(&mut bytes, &addresses)?;
        assert_eq!(bytes.len(), ipv4.byte_limit());
        assert!(ipv4.read(&bytes)? == addresses);
        bytes.push(0);
        assert!(ipv4.read(&bytes).is_err());

        let addresses = (1..=32)
            .map(|index| Answer::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, index)))
            .collect::<Vec<_>>();
        bytes.clear();
        dual.write(&mut bytes, &addresses)?;
        assert_eq!(bytes.len(), dual.byte_limit());
        assert!(ipv6.read(&bytes)? == addresses);
        assert!(dual.read(&bytes)? == addresses);
        Ok(())
    }

    #[test]
    fn reverse_allows_one_complete_name_in_its_own_budget() -> io::Result<()> {
        let reverse = ReplyShape::Reverse;
        let mut bytes = Vec::new();
        let max_name = [
            "x".repeat(63),
            "y".repeat(63),
            "z".repeat(63),
            "w".repeat(61),
        ]
        .join(".");
        assert_eq!(max_name.len(), MAX_NAME_LENGTH);
        reverse.write(&mut bytes, &[Answer::Name(max_name.clone())])?;
        assert_eq!(bytes.len(), reverse.byte_limit());
        assert!(reverse.read(&bytes)?.as_slice() == [Answer::Name(max_name)]);
        bytes[RESPONSE_LEN] = 0xff;
        assert!(reverse.read(&bytes).is_err());
        bytes[RESPONSE_LEN] = 0;
        assert!(reverse.read(&bytes).is_err());

        bytes.clear();
        let oversized = "x".repeat(MAX_NAME_LENGTH + 1);
        assert!(
            reverse
                .write(&mut bytes, &[Answer::Name(oversized)])
                .is_err()
        );
        assert!(
            reverse
                .write(
                    &mut bytes,
                    &[Answer::Name("one".into()), Answer::Name("two".into())]
                )
                .is_err()
        );
        assert!(bytes.is_empty());

        // Two short names fit the byte ceiling but violate the reverse
        // answer count even if the child bypasses its encoder.
        let mut invalid = [0; 64];
        let first = encode_response(WORKER_ID, Reply::Hostname(b"one"), &mut invalid)
            .map_err(wire_error)?;
        let second = encode_response(WORKER_ID, Reply::Hostname(b"two"), &mut invalid[first..])
            .map_err(wire_error)?;
        let offset = first + second;
        let end =
            encode_response(WORKER_ID, Reply::End, &mut invalid[offset..]).map_err(wire_error)?;
        assert!(reverse.read(&invalid[..offset + end]).is_err());
        Ok(())
    }
}
