//! Admission for one original official STORE frame.
use super::{Client, admission::Admission};
use crate::{Error, Kind, Limits, Operation, SecretKey, Stored, ipc};
use gnunet_gnsrecord::RecordData;
use gnunet_types::Error as Fault;

impl<'id> Client<'id> {
    /// Submit a checked preencoded batch in one official frame. The transaction
    /// flag applies only to the original frame.
    pub fn store(
        &mut self,
        zone: &SecretKey,
        sets: ipc::RecordSets<'_>,
        single_tx: bool,
        until: u64,
    ) -> Result<Operation<'id>, Error> {
        if usize::from(sets.count()) > self.limits.record_sets {
            return Err(Fault::TooLarge.into());
        }
        for set in sets.iter() {
            check_set(self.limits, set?)?;
        }
        let rid = self.rid()?;
        self.append(
            ipc::Request::Store {
                rid,
                zone: zone.view()?,
                single_tx: u16::from(single_tx),
                reserved: 0,
                sets,
            },
            Kind::Store,
            None,
            until,
        )
    }

    /// Submit all borrowed sets as one frame, or refuse the whole operation.
    pub fn store_sets(
        &mut self,
        zone: &SecretKey,
        sets: &[ipc::StoreSet<'_>],
        single_tx: bool,
        until: u64,
    ) -> Result<Stored<'id>, Error> {
        let limits = self.limits;
        let admission = self.admit(until)?;
        if sets.len() > limits.record_sets {
            return Err(Fault::TooLarge.into());
        }
        for &set in sets {
            check_set(limits, set)?;
        }
        let frame = ipc::StoreEncoding::from_sets(sets)?;
        submit(admission, zone, frame, single_tx)
    }

    /// Submit the largest complete-set prefix that fits the current frame budget.
    /// The caller explicitly submits any remainder as a separate operation.
    pub fn store_batch(
        &mut self,
        zone: &SecretKey,
        sets: &[ipc::StoreSet<'_>],
        single_tx: bool,
        until: u64,
    ) -> Result<Stored<'id>, Error> {
        let limits = self.limits;
        let admission = self.admit(until)?;
        let frame = ipc::StoreEncoding::prefix(
            sets,
            admission.frame_budget(),
            u16::try_from(limits.record_sets).unwrap_or(u16::MAX),
            |set| check_set(limits, set),
        )?;
        submit(admission, zone, frame, single_tx)
    }

    /// Replace one label directly from typed record values in a single frame.
    /// An empty record slice deletes the label.
    pub fn store_records(
        &mut self,
        zone: &SecretKey,
        label: &[u8],
        records: &[RecordData<'_>],
        single_tx: bool,
        until: u64,
    ) -> Result<Operation<'id>, Error> {
        let label = self.label(label, false)?;
        if records.len() > self.limits.records {
            return Err(Fault::TooLarge.into());
        }
        let admission = self.admit(until)?;
        let frame = ipc::StoreEncoding::for_records(label, records)?;
        Ok(submit(admission, zone, frame, single_tx)?.operation)
    }
}

fn check_set(limits: Limits, set: ipc::StoreSet<'_>) -> Result<(), Fault> {
    if set.label.wire_bytes().len() > limits.label_bytes {
        return Err(Fault::TooLarge);
    }
    if !set.label.is_canonical() {
        return Err(Fault::InvalidInput);
    }
    if usize::from(set.records.count()) > limits.records {
        return Err(Fault::TooLarge);
    }
    Ok(())
}

fn submit<'id>(
    admission: Admission<'_, 'id>,
    zone: &SecretKey,
    frame: ipc::StoreEncoding<'_>,
    single_tx: bool,
) -> Result<Stored<'id>, Error> {
    let zone = zone.view()?;
    let frame_bytes = frame.encoded_len();
    let operation = admission.submit(frame_bytes, Kind::Store, None, |rid, output| {
        frame.encode(rid, zone, u16::from(single_tx), 0, output)
    })?;
    Ok(Stored {
        operation,
        sets_sent: frame.count(),
        frame_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cancellation, EndpointSource, Instance};
    use gnunet_wire::official::identity::{KEY_LEN, KeyType};

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Admission results are compared before driving any IO."
    )]
    fn store_refuses_whole_batch_or_admits_prefix_under_shared_budget() -> Result<(), Error> {
        let instance = Instance::new();
        let endpoint = EndpointSource::unix("unused.sock".into());
        let until = endpoint.clock().sample()?.now.as_micros() + 10_000_000;
        let mut mock = [0x42; KEY_LEN];
        mock[..4].copy_from_slice(&KeyType::Eddsa.value().to_be_bytes());
        let zone = SecretKey::from_serialized(&mock)?;
        let empty = ipc::Records::empty()?;
        let sets = [
            ipc::StoreSet {
                label: ipc::CString::new(b"one")?,
                records: empty,
                reserved: 0,
            },
            ipc::StoreSet {
                label: ipc::CString::new(b"two")?,
                records: empty,
                reserved: 0,
            },
        ];
        let mut client = Client::new(
            &instance,
            endpoint,
            Limits {
                source_bytes: 128,
                ..Limits::default()
            },
        )?;
        let first = client.store_sets(&zone, &sets[..1], true, until)?;
        assert_eq!(first.frame_bytes, 64);
        assert_eq!(client.available_frame_bytes(), 64);
        assert!(matches!(
            client.store_sets(&zone, &sets, true, until),
            Err(Error::Protocol(Fault::Capacity))
        ));
        assert_eq!(client.pending(), 1);
        let prefix = client.store_batch(&zone, &sets, true, until)?;
        assert_eq!(prefix.sets_sent, 1);
        assert_eq!(prefix.frame_bytes, 64);
        assert_eq!(client.request_id(prefix.operation)?, Some(1));
        assert_eq!(client.available_frame_bytes(), 0);
        assert_eq!(client.cancel(first.operation)?, Cancellation::Unsent);
        assert_eq!(client.available_frame_bytes(), 64);
        assert_eq!(client.cancel(prefix.operation)?, Cancellation::Unsent);
        assert_eq!(client.available_frame_bytes(), 128);
        let all = client.store_sets(&zone, &sets, true, until)?;
        assert_eq!((all.sets_sent, all.frame_bytes), (2, 76));
        Ok(())
    }
}
