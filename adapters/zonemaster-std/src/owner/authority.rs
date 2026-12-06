//! Confirm that an older stream row can still supply relative private records.

use super::{Bound, Failure, Fault, Pending, namestore};
use gnunet_client_host::EndpointSource;
use gnunet_gnsrecord::{RecordData, RecordFlags, RecordType};
use gnunet_wire::official::namestore::{Records, Response};
use std::task::{Context, Poll};

pub(super) enum State<'id> {
    Unchecked,
    Checking(namestore::Operation<'id>),
    Approved,
}

pub(super) enum Confirmation {
    Activity,
    Current,
    Changed,
}

// Each stream owns one lazily connected LOOKUP client. Do not consume more
// stream rows while a lookup is outstanding or restart the original row's budget.
pub(super) struct Verifier<'id> {
    instance: &'id namestore::Instance,
    endpoint: EndpointSource,
    limits: namestore::Limits,
    client: Option<namestore::Client<'id>>,
}

impl<'id> Verifier<'id> {
    pub(super) fn new(
        instance: &'id namestore::Instance,
        endpoint: EndpointSource,
        mut limits: namestore::Limits,
    ) -> Self {
        limits.operations = 1;
        limits.reconnect = false;
        Self {
            instance,
            endpoint,
            limits,
            client: None,
        }
    }

    pub(super) fn start(
        &mut self,
        zone: &namestore::SecretKey,
        label: &[u8],
        bounds: Bound,
    ) -> Result<State<'id>, Failure> {
        let client = match &mut self.client {
            Some(client) => client,
            slot @ None => slot.insert(namestore::Client::new(
                self.instance,
                self.endpoint.duplicate()?,
                self.limits,
            )?),
        };
        // Maintenance and synthesized nicknames do not authorize a live record.
        let request = client.lookup(
            zone,
            label,
            namestore::ipc::Filter::NONE.bits(),
            bounds.expires,
        )?;
        Ok(State::Checking(request))
    }

    pub(super) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        pending: &Pending<'id>,
    ) -> Poll<Result<Confirmation, Failure>> {
        let State::Checking(request) = pending.authority else {
            return Poll::Ready(Err(Fault::Conflict.into()));
        };
        let client = self.client.as_mut().ok_or(Fault::Conflict)?;
        let progress = match client.poll(cx, Some(pending.bounds.hard)) {
            Poll::Ready(progress) => progress?,
            Poll::Pending => return Poll::Pending,
        };
        let confirmation = match progress {
            namestore::Progress::Completed(done) => {
                if done.operation != request || done.kind != namestore::Kind::Lookup {
                    return Poll::Ready(Err(Fault::StaleGeneration.into()));
                }
                match done.outcome {
                    namestore::Outcome::Reply(reply)
                        if done.epoch.is_some() && done.epoch == client.epoch() =>
                    {
                        let Response::Records { records, .. } = pending.reply.view()? else {
                            return Poll::Ready(Err(Fault::Malformed.into()));
                        };
                        confirm(records, reply.view()?)?
                    }
                    namestore::Outcome::Local { .. } => {
                        return Poll::Ready(Err(Fault::Deadline.into()));
                    }
                    namestore::Outcome::Reply(_) => {
                        return Poll::Ready(Err(Fault::StaleGeneration.into()));
                    }
                }
            }
            namestore::Progress::Lost { cause, .. } => {
                return Poll::Ready(Err(
                    format!("NAMESTORE publication lookup: {cause:?}").into()
                ));
            }
            namestore::Progress::Unavailable(error) => return Poll::Ready(Err(error.into())),
            namestore::Progress::WaitDeadline => return Poll::Ready(Err(Fault::Deadline.into())),
            namestore::Progress::Closed => return Poll::Ready(Err(Fault::Closed.into())),
            namestore::Progress::ConnectRetry { error, .. } => {
                return Poll::Ready(Err(error.into()));
            }
            _ => Confirmation::Activity,
        };
        Poll::Ready(Ok(confirmation))
    }
}

fn ordinary(records: Records<'_>) -> impl Iterator<Item = Result<RecordData<'_>, Fault>> {
    records.records().iter().filter(|record| match record {
        Ok(record) => {
            !record.flags.contains(RecordFlags::MAINTENANCE)
                && !(record.record_type == RecordType::NICK
                    && record.flags.contains(RecordFlags::SUPPLEMENTAL))
        }
        Err(_) => true,
    })
}

#[cfg(all(test, unix))]
mod tests;

pub(super) fn required(records: Records<'_>) -> bool {
    ordinary(records).any(|record| match record {
        Ok(record) => {
            record.has_relative_expiration() && record.flags.contains(RecordFlags::PRIVATE)
        }
        Err(_) => true,
    })
}

fn confirm(original: Records<'_>, lookup: Response<'_>) -> Result<Confirmation, Fault> {
    let Response::Lookup { found, records, .. } = lookup else {
        return Err(Fault::Malformed);
    };
    // Look up the same canonical label/key through the checked NAMESTORE
    // client. Match the full ordinary set: a different row with the same
    // private subset does not reauthorize old public data.
    match found {
        1 => {
            let mut current = ordinary(records);
            for record in ordinary(original) {
                if Some(record?) != current.next().transpose()? {
                    return Ok(Confirmation::Changed);
                }
            }
            if current.next().transpose()?.is_none() {
                Ok(Confirmation::Current)
            } else {
                Ok(Confirmation::Changed)
            }
        }
        0 => Ok(Confirmation::Changed),
        _ => Err(Fault::NotReady),
    }
}
