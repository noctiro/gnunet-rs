//! Replay a store and hand out one checked value file at a time before publication.

use super::{
    Error, Index, Limits, ProtocolError, Recovery, RecoveryRecord, Store, codec,
    files::{Files, Snapshot},
    policy::Reclamation,
};
use std::{
    io::{BufReader, Seek, SeekFrom},
    path::Path,
};

struct Replayed {
    index: Index,
    wal_bytes: u64,
    snapshot: Option<Snapshot>,
}

struct Loaded {
    index: Index,
    wal_bytes: u64,
    reclamation: Reclamation,
}

impl Store {
    /// Open/create only this versioned Rust directory, acquire its real writer
    /// lock and replay its complete WAL prefix. A torn final append is truncated
    /// and synced; a complete corrupt record is refused, not silently discarded.
    pub fn open(path: impl AsRef<Path>, limits: Limits) -> Result<Self, Error> {
        Self::open_and_fold(path, limits, (), |_, _| Ok(())).map(|(store, ())| store)
    }

    /// Open the store and build caller state from the recovered records in UID
    /// order. Each value is opened once beneath the pinned values directory and
    /// checked for its recorded length. The callback can authenticate and read
    /// it into a caller-owned buffer with [`SelectedValue::read`].
    ///
    /// Keep derived state in the accumulator. It is returned with the store
    /// only after the final writer, namespace and WAL authority checks succeed.
    ///
    /// # Errors
    /// Returns the first storage or callback error. The partially built state
    /// is dropped; on-disk recovery of the selected prefix can already have run.
    ///
    /// [`SelectedValue::read`]: gnunet_datastore::backend::SelectedValue::read
    pub fn open_and_fold<T, E>(
        path: impl AsRef<Path>,
        limits: Limits,
        state: T,
        visit: impl FnMut(&mut T, RecoveryRecord<'_>) -> Result<(), E>,
    ) -> Result<(Self, T), E>
    where
        E: From<Error>,
    {
        if limits.max_records == 0
            || limits.max_transaction_ops == 0
            || limits.max_wal_bytes < codec::MIN_TRANSACTION_BYTES
            || limits.checkpoint_bytes == 0
            || limits.checkpoint_bytes > limits.max_wal_bytes
        {
            return Err(Error::protocol("limits", ProtocolError::InvalidInput).into());
        }

        let mut files = Files::open(path.as_ref())?;
        let (
            Loaded {
                index,
                wal_bytes,
                reclamation,
            },
            state,
        ) = load(&mut files, limits, state, visit)?;
        let store = Self {
            files,
            limits,
            index,
            reclamation,
            wal_bytes,
            unknown: None,
            pending_sequence: None,
            last_unknown: None,
            cleanup: None,
            #[cfg(test)]
            test_fault: None,
        };
        Ok((store, state))
    }

    /// Re-read and durably settle only the original fenced store. A physical
    /// authority mismatch remains a refusal. Rebuild the service core/MQs after
    /// recovery; the core's global Unknown latch intentionally has no clear API.
    pub fn recover(&mut self) -> Result<Recovery, Error> {
        if self.unknown.is_none() {
            return Err(Error::protocol(
                "recovery-not-required",
                ProtocolError::NotReady,
            ));
        }
        let pending = self.pending_sequence;
        let (
            Loaded {
                index,
                wal_bytes,
                reclamation,
            },
            (),
        ) = load(&mut self.files, self.limits, (), |_, _| Ok(())).map_err(Error::unknown)?;
        let report = Recovery {
            sequence: index.sequence,
            candidate_committed: pending.map(|candidate| index.sequence >= candidate),
        };
        self.index = index;
        self.reclamation = reclamation;
        self.wal_bytes = wal_bytes;
        self.unknown = None;
        self.pending_sequence = None;
        Ok(report)
    }
}

fn load<T, E>(
    files: &mut Files,
    limits: Limits,
    mut state: T,
    mut visit: impl FnMut(&mut T, RecoveryRecord<'_>) -> Result<(), E>,
) -> Result<(Loaded, T), E>
where
    E: From<Error>,
{
    let Replayed {
        index,
        wal_bytes,
        snapshot,
    } = replay(files, limits)?;
    for row in index.rows().iter() {
        visit(&mut state, files.recovery_record(row)?)?;
    }
    let reclamation = Reclamation::new(index.rows())?;
    files
        .wal
        .seek(SeekFrom::Start(wal_bytes))
        .map_err(|e| Error::io("wal-append-seek", e))?;
    Store::wal_ready(files, wal_bytes)?;
    files.adopt_snapshot(snapshot)?;
    Ok((
        Loaded {
            index,
            wal_bytes,
            reclamation,
        },
        state,
    ))
}

fn replay(files: &mut Files, limits: Limits) -> Result<Replayed, Error> {
    let mut snapshot = files.verified_snapshot()?;
    let mut index = if let Some(snapshot) = &mut snapshot {
        let decoded = codec::read_snapshot(&mut snapshot.file, limits)
            .map_err(|e| Error::codec("snapshot-read", e))?;
        Index::from_snapshot(decoded)?
    } else {
        Index::empty()
    };
    let size = files
        .wal
        .metadata()
        .map_err(|e| Error::io("wal-read-size", e))?
        .len();
    if size > limits.max_wal_bytes {
        return Err(Error::protocol(
            "wal-read-capacity",
            ProtocolError::Capacity,
        ));
    }
    files
        .wal
        .seek(SeekFrom::Start(0))
        .map_err(|e| Error::io("wal-read-seek", e))?;
    let checkpoint_sequence = index.sequence;
    let checkpoint_highwater = index.highwater;
    let mut last_wal_sequence = 0_u64;
    let mut valid = 0_u64;
    let mut scratch = codec::WalScratch::default();
    let mut wal = BufReader::new(&files.wal);
    loop {
        match codec::read_tx(&mut wal, limits, &mut scratch)
            .map_err(|e| Error::codec("wal-read", e))?
        {
            codec::TxRead::End => break,
            codec::TxRead::Torn { bytes_read } => {
                if valid.checked_add(bytes_read) != Some(size) {
                    return Err(Error::protocol("wal-tail-size", ProtocolError::Malformed));
                }
                files
                    .wal
                    .set_len(valid)
                    .map_err(|e| Error::io("wal-tail-truncate", e))?;
                files
                    .wal
                    .sync_all()
                    .map_err(|e| Error::io("wal-tail-sync", e))?;
                break;
            }
            codec::TxRead::Complete {
                seq,
                hwm,
                mutation,
                bytes,
            } => {
                valid = valid
                    .checked_add(bytes)
                    .ok_or_else(|| Error::protocol("wal-length", ProtocolError::Overflow))?;
                if valid > limits.max_wal_bytes {
                    return Err(Error::protocol("wal-length", ProtocolError::Capacity));
                }
                if seq <= last_wal_sequence {
                    return Err(Error::protocol("wal-order", ProtocolError::Malformed));
                }
                last_wal_sequence = seq;
                if seq <= checkpoint_sequence {
                    if hwm > checkpoint_highwater
                        || (seq == checkpoint_sequence && hwm != checkpoint_highwater)
                    {
                        return Err(Error::protocol(
                            "checkpoint-highwater",
                            ProtocolError::Malformed,
                        ));
                    }
                    continue;
                }
                if index.sequence.checked_add(1) != Some(seq) {
                    return Err(Error::protocol("wal-sequence", ProtocolError::Malformed));
                }
                let mutation = mutation.ok_or_else(|| {
                    Error::protocol("wal-operation-shape", ProtocolError::Malformed)
                })?;
                let change = index.validate(mutation, hwm, limits.max_transaction_ops)?;
                index.transact(change, seq, limits.max_records, |_| {}, || Ok(()))?;
                if index.rows().len() > limits.max_records {
                    return Err(Error::protocol(
                        "replay-entry-capacity",
                        ProtocolError::Capacity,
                    ));
                }
            }
        }
    }
    // Sync the exact snapshot read by replay and the selected WAL prefix.
    // Native naming barriers are tracked separately from file data.
    if let Some(snapshot) = &snapshot {
        snapshot
            .file
            .sync_all()
            .map_err(|e| Error::io("recovery-snapshot-sync", e))?;
    }
    files
        .wal
        .sync_all()
        .map_err(|e| Error::io("recovery-wal-sync", e))?;
    files.sync_names()?;
    Ok(Replayed {
        index,
        wal_bytes: valid,
        snapshot,
    })
}
