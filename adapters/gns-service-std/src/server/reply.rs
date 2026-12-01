//! One-time reply preparation and synchronous ownership transfer to the original MQ.
use super::{Peer, Reply};
use gnunet_client::gns::{self, WireId};
use gnunet_gns::{Failure, QueryId, Record};
use gnunet_types::Error as Fault;

pub(super) struct ReplyPlan {
    records: Vec<Record>,
    encoded_len: usize,
    failure: Option<Failure>,
}

pub(super) struct Queued {
    pub(super) records: usize,
    pub(super) failure: Option<Failure>,
}

pub(super) enum CallState<'query> {
    Resolving(QueryId<'query>),
    Ready(ReplyPlan),
    Queued,
}

impl<'query> CallState<'query> {
    pub(super) fn query(&self) -> Option<QueryId<'query>> {
        match self {
            Self::Resolving(query) => Some(*query),
            Self::Ready(_) | Self::Queued => None,
        }
    }

    pub(super) fn try_queue(
        &mut self,
        peer: &mut Peer<'_>,
        origin: Reply,
    ) -> Result<Option<Queued>, Fault> {
        let Self::Ready(plan) = self else {
            return Ok(None);
        };
        if !peer.try_queue(origin, plan.encoded_len, |bytes| {
            plan.encode(origin.wire, bytes)
        })? {
            return Ok(None);
        }
        let queued = Queued {
            records: plan.records.len(),
            failure: plan.failure,
        };
        // No fallible work follows ownership transfer into the immutable FIFO.
        *self = Self::Queued;
        Ok(Some(queued))
    }
}

impl ReplyPlan {
    pub(super) fn new(outcome: Result<Vec<Record>, Failure>) -> Self {
        let records = match outcome {
            Ok(records) => records,
            Err(failure) => return Self::empty(Some(failure)),
        };
        let encoded_len = gnunet_gnsrecord::serialized_len(records.iter().map(Record::as_data))
            .and_then(|body| {
                body.checked_add(gns::RESULT_HEADER_LEN)
                    .ok_or(Fault::Overflow)
            });
        match encoded_len {
            Ok(encoded_len) if encoded_len <= usize::from(u16::MAX) => Self {
                records,
                encoded_len,
                failure: None,
            },
            _ => Self::empty(Some(Failure::Fault(Fault::TooLarge))),
        }
    }

    fn empty(failure: Option<Failure>) -> Self {
        Self {
            records: Vec::new(),
            encoded_len: gns::RESULT_HEADER_LEN,
            failure,
        }
    }

    fn encode(&self, wire: WireId, bytes: &mut [u8]) -> Result<usize, Fault> {
        let count = u32::try_from(self.records.len()).map_err(|_| Fault::TooLarge)?;
        let n = gns::encode_result_header(
            wire,
            count,
            self.encoded_len - gns::RESULT_HEADER_LEN,
            bytes,
        )?;
        let mut tail = &mut bytes[gns::RESULT_HEADER_LEN..n];
        for record in &self.records {
            let written = record.as_data().encode(tail)?;
            tail = &mut tail[written..];
        }
        tail.fill(0);
        Ok(n)
    }
}

#[cfg(test)]
mod tests;
