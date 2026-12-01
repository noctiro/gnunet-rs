//! DNS-SD records and the first complete batch of requested answers.
use super::Answer;
use gnunet_dns::{MAX_NAME_LENGTH, Name};
use std::{io, net::Ipv4Addr};

const MORE_COMING: u32 = 0x1;
const ADD: u32 = 0x2;

#[derive(Clone, Copy)]
#[repr(u16)]
pub(super) enum Kind {
    A = 1,
    Ptr = 12,
    Aaaa = 28,
}

impl Kind {
    pub(super) fn decode(self, bytes: &[u8]) -> io::Result<Option<Answer>> {
        let answer = match self {
            Self::A => {
                let octets: [u8; 4] = bytes.try_into().map_err(|_| io::ErrorKind::InvalidData)?;
                Answer::V4(Ipv4Addr::from(octets))
            }
            Self::Aaaa => {
                let octets: [u8; 16] = bytes.try_into().map_err(|_| io::ErrorKind::InvalidData)?;
                return Ok(Answer::unscoped_ipv6(octets));
            }
            Self::Ptr => {
                let name = Name::from_wire(bytes).map_err(|_| io::ErrorKind::InvalidData)?;
                let mut dotted = [0; MAX_NAME_LENGTH];
                let count = name
                    .write_dotted(&mut dotted)
                    .map_err(|_| io::ErrorKind::InvalidData)?;
                if name
                    .labels()
                    .any(|label| label.contains(&0) || label.contains(&b'.'))
                {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let text = if count == 0 {
                    "."
                } else {
                    std::str::from_utf8(&dotted[..count]).map_err(|_| io::ErrorKind::InvalidData)?
                };
                Answer::Name(text.to_owned())
            }
        };
        Ok(Some(answer))
    }
}

pub(super) enum Update {
    Record { flags: u32, record: Record },
    NoRecord,
}

pub(super) enum Record {
    Requested {
        interface: u32,
        // DNS-SD reported the requested record, but RESOLVER cannot transmit
        // addresses that require an interface scope.
        answer: Option<Answer>,
    },
    Intermediate,
}

pub(super) struct Batch {
    limit: usize,
    // None is an intermediate-only batch. Some(empty) can be a real result
    // when all the requested records require scopes or were removed.
    rows: Option<Vec<(u32, Answer)>>,
}

impl Batch {
    pub(super) fn new(limit: usize) -> Self {
        Self { limit, rows: None }
    }

    pub(super) fn receive(&mut self, update: Update) -> io::Result<Option<Vec<Answer>>> {
        if let Update::Record { flags, record } = update {
            if let Record::Requested { interface, answer } = record {
                let rows = self.rows.get_or_insert_with(Vec::new);
                if let Some(answer) = answer {
                    Self::update(rows, self.limit, flags, interface, answer)?;
                }
            }
            // MoreComing covers the callback batch, including CNAMEs and
            // other intermediates. Only a requested record or a negative
            // answer can settle the lookup.
            if flags & MORE_COMING != 0 || self.rows.is_none() {
                return Ok(None);
            }
        }

        let Some(rows) = self.rows.take() else {
            return Ok(Some(Vec::new()));
        };
        let mut answers = Vec::new();
        answers
            .try_reserve_exact(rows.len())
            .map_err(io::Error::other)?;
        for (_, answer) in rows {
            if !answers.contains(&answer) {
                answers.push(answer);
            }
        }
        Ok(Some(answers))
    }

    fn update(
        rows: &mut Vec<(u32, Answer)>,
        limit: usize,
        flags: u32,
        interface: u32,
        answer: Answer,
    ) -> io::Result<()> {
        let previous = rows
            .iter()
            .position(|(index, value)| *index == interface && value == &answer);
        if flags & ADD != 0 {
            if previous.is_none() {
                if rows.len() == limit {
                    return Err(io::ErrorKind::OutOfMemory.into());
                }
                rows.try_reserve(1).map_err(io::Error::other)?;
                rows.push((interface, answer));
            }
        } else if let Some(index) = previous {
            let _removed = rows.remove(index);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Assert the DNS-SD record and callback batch boundaries"
    )]

    use super::*;
    use std::net::Ipv6Addr;

    fn record(flags: u32, record: Record) -> Update {
        Update::Record { flags, record }
    }

    #[test]
    fn intermediate_batch_boundary_delivers_requested_address() -> io::Result<()> {
        let mut batch = Batch::new(2);
        let address = Ipv4Addr::new(192, 0, 2, 10);
        assert!(batch.receive(record(ADD, Record::Intermediate))?.is_none());
        assert!(
            batch
                .receive(record(
                    MORE_COMING | ADD,
                    Record::Requested {
                        interface: 4,
                        answer: Some(Answer::V4(address)),
                    },
                ))?
                .is_none()
        );
        let answers = batch.receive(record(ADD, Record::Intermediate))?;
        assert!(answers == Some(vec![Answer::V4(address)]));
        Ok(())
    }

    #[test]
    fn scoped_address_and_negative_answer_retire_the_query() -> io::Result<()> {
        let mut batch = Batch::new(2);
        assert!(batch.receive(record(0, Record::Intermediate))?.is_none());
        let scoped = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        assert!(
            batch
                .receive(record(
                    MORE_COMING | ADD,
                    Record::Requested {
                        interface: 4,
                        answer: Kind::Aaaa.decode(&scoped.octets())?,
                    },
                ))?
                .is_none()
        );
        let answers = batch.receive(record(ADD, Record::Intermediate))?;
        assert!(answers.is_some_and(|answers| answers.is_empty()));

        let mut batch = Batch::new(2);
        assert!(batch.receive(record(ADD, Record::Intermediate))?.is_none());
        assert!(
            batch
                .receive(Update::NoRecord)?
                .is_some_and(|answers| answers.is_empty())
        );
        Ok(())
    }

    #[test]
    fn decodes_complete_ptr_record() -> io::Result<()> {
        let ptr = Kind::Ptr.decode(b"\x04test\x07example\x00")?;
        assert!(matches!(ptr, Some(Answer::Name(name)) if name == "test.example"));
        assert!(Kind::Ptr.decode(b"\x04test").is_err());
        Ok(())
    }
}
