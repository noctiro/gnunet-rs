//! One validated lookup result and the receive storage that backs it.

use super::{
    BoundedClient, Epoch, Error as ConnectError, LossCause, Progress, QueryId, RecordData,
    RecordSet, WireId,
};
use gnunet_client::gns::{LookupResult, MAX_RESULT_RECORDS, RESULT_HEADER_LEN};
use gnunet_service_runtime::framing::OwnedFrame;
use gnunet_types::Error;
use std::iter::FusedIterator;

/// Retained service observation, readable after the original connection closes.
pub struct Answer<'a> {
    epoch: Epoch<'a>,
    query: QueryId<'a>,
    reply: Reply,
}

/// An original validated GNS reply independent of the delivering client.
pub struct Reply {
    frame: OwnedFrame,
    layout: Layout,
}

/// Fixed-size structural metadata. Both extents fit in the frame's u16 size.
/// Kept private with the dispatch path that validated and transferred the frame.
struct Layout {
    id: WireId,
    count: u16,
    record_bytes: u16,
}

impl Layout {
    fn from_result(result: LookupResult<'_>) -> Result<Self, Error> {
        let records = result.records();
        Ok(Self {
            id: result.id(),
            count: u16::try_from(records.len()).map_err(|_| Error::TooLarge)?,
            record_bytes: u16::try_from(records.record_bytes().len())
                .map_err(|_| Error::TooLarge)?,
        })
    }

    fn records<'a>(&self, frame: &'a OwnedFrame) -> AnswerRecords<'a> {
        AnswerRecords {
            body: &frame.bytes()[RESULT_HEADER_LEN..],
            count: self.count.into(),
            record_bytes: self.record_bytes.into(),
        }
    }
}

impl<'a> Answer<'a> {
    /// Original physical connection on which the reply arrived.
    #[must_use]
    pub const fn epoch(&self) -> Epoch<'a> {
        self.epoch
    }

    /// Original query, already retired before this observation was returned.
    #[must_use]
    pub const fn query(&self) -> QueryId<'a> {
        self.query
    }

    /// Echoed wire identifier from the original service reply.
    #[must_use]
    pub const fn id(&self) -> WireId {
        self.reply.id()
    }

    /// The exact immutable official response bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.reply.bytes()
    }

    /// Borrow records without revalidating the frame or allocating a record table.
    #[must_use]
    pub fn records(&self) -> AnswerRecords<'_> {
        self.reply.records()
    }

    /// Transfer the original reply without retaining a query or connection token.
    #[must_use]
    pub fn into_reply(self) -> Reply {
        self.reply
    }
}

impl Reply {
    /// Echoed wire identifier from the original service reply.
    #[must_use]
    pub const fn id(&self) -> WireId {
        self.layout.id
    }

    /// The exact immutable official response bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.frame.bytes()
    }

    /// Borrow records without validating or allocating a record table again.
    #[must_use]
    pub fn records(&self) -> AnswerRecords<'_> {
        self.layout.records(&self.frame)
    }
}

/// Structurally checked records borrowed from an answer.
/// This view does not authenticate or interpret record values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnswerRecords<'a> {
    body: &'a [u8],
    count: usize,
    record_bytes: usize,
}

impl<'a> AnswerRecords<'a> {
    /// Count supplied by the original reply.
    #[must_use]
    pub const fn len(self) -> usize {
        self.count
    }

    /// Whether the service returned zero records.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }

    /// Exact serialized records, excluding trailing padding.
    #[must_use]
    pub fn record_bytes(self) -> &'a [u8] {
        &self.body[..self.record_bytes]
    }

    /// Original trailing zero padding.
    #[must_use]
    pub fn padding(self) -> &'a [u8] {
        &self.body[self.record_bytes..]
    }

    /// Decode record headers on demand while borrowing each payload from the reply.
    pub fn iter(self) -> impl FusedIterator<Item = Result<RecordData<'a>, Error>> + Clone {
        RecordData::iter_unpadded(self.record_bytes())
    }

    /// Hand the record set to a portable operation that requires its own checked
    /// wire type. Ordinary consumers should borrow through the view and iterator.
    pub fn parse_record_set(self) -> Result<RecordSet<'a>, Error> {
        RecordSet::parse(self.body, self.count, self.count)
    }
}

impl<'a, const R: usize, const N: usize> BoundedClient<'a, R, N> {
    pub(super) fn dispatch(&mut self, epoch: Epoch<'a>) -> Result<Progress<'a>, ConnectError> {
        let framed = self.channel.framing_mut().ok_or(Error::NotReady)?;
        let input = framed.frame().ok_or(Error::NotReady)?;
        // The wire bound drives structural validation. The delivery limit only
        // applies after the reply has matched a query on this connection.
        let matched = match self.core.prepare_receive(epoch, input, MAX_RESULT_RECORDS) {
            Ok(matched) => matched,
            Err(error) => return self.retire(LossCause::Protocol(error)),
        };
        let Some((pending, result)) = matched else {
            framed.release_frame();
            return Ok(Progress::Ignored(epoch));
        };
        if result.records().len() > self.limits.records {
            framed.release_frame();
            return Ok(Progress::Refused {
                epoch,
                query: pending.retire(),
                reason: Error::Capacity,
            });
        }
        let layout = Layout::from_result(result)?;
        let frame = match framed.try_take_frame(self.limits.frame_bytes) {
            Ok(Some(frame)) => frame,
            Ok(None) => return Err(Error::NotReady.into()),
            Err(Error::Capacity) => return Ok(Progress::Capacity(epoch)),
            Err(error) => return Err(error.into()),
        };
        // The cursor transfers the same bytes it lent above, even if a
        // compact copy is needed. Retire the query only once those bytes are owned.
        Ok(Progress::Answer(Answer {
            epoch,
            query: pending.retire(),
            reply: Reply { frame, layout },
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_client::gns::encode_result;
    use gnunet_gnsrecord::{RECORD_HEADER_LEN, RecordFlags, RecordType};

    #[test]
    fn retained_records_preserve_zero_header_and_borrow_original_payload() -> Result<(), Error> {
        let id = WireId::from_counter(23);
        let zero = RecordData {
            expiration_time: 0,
            record_type: RecordType::new(0),
            flags: RecordFlags::from_bits_preserve(0),
            data: &[],
        };
        let address = RecordData {
            record_type: RecordType::A,
            data: &[192, 0, 2, 23],
            ..zero
        };
        let mut bytes = [0; 128];
        let written = encode_result(id, &[zero, address], &mut bytes)?;
        let input = &bytes[..written];
        assert_eq!(
            &input[RESULT_HEADER_LEN..][..RECORD_HEADER_LEN],
            &[0; RECORD_HEADER_LEN]
        );
        let layout = Layout::from_result(LookupResult::decode(input, 2)?)?;
        let frame = OwnedFrame::copy_from(input)?;
        let records = layout.records(&frame);
        assert_eq!(layout.id, id);
        assert_eq!(records.len(), 2);
        assert!(!records.padding().is_empty());
        let mut iter = records.iter();
        assert_eq!(iter.next(), Some(Ok(zero)));
        let observed = records.iter().nth(1).ok_or(Error::NotReady)??;
        assert_eq!(observed, address);
        assert!(std::ptr::eq(
            observed.data,
            &frame.bytes()[RESULT_HEADER_LEN + 2 * RECORD_HEADER_LEN
                ..RESULT_HEADER_LEN + records.record_bytes().len()],
        ));
        assert_eq!(iter.next(), Some(Ok(address)));
        assert_eq!(iter.next(), None);
        Ok(())
    }
}
