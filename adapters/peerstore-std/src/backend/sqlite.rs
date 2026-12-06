//! Transactional PEERSTORE rows behind the live service catalog.

mod schema;
#[cfg(test)]
mod tests;

use super::{
    Failure, Limits,
    catalog::{Catalog, Mode, Stored},
};
use gnunet_sqlite_host::{Error, Exclusive, Fault, OpenMode};
use gnunet_wire::official::peerstore::RECORD_PREFIX;
use rusqlite::{Transaction, params};
use std::{io, path::Path};

const MAX_SQL_ROW_BYTES: usize = u16::MAX as usize + 1024;

const REPLACE: &str = "DELETE FROM records WHERE peer = ?1 AND subsystem = ?2 AND key = ?3";
const INSERT: &str = "INSERT INTO records (uid, peer, subsystem, key, expiry, value)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6)";
const EXPIRE: &str = "DELETE FROM records WHERE expiry < ?1";

pub(super) struct Sqlite {
    db: Exclusive,
    sequence: u64,
    failure: Option<Failure>,
}

impl Sqlite {
    pub(super) fn open(filename: &Path, limits: Limits) -> Result<(Self, Catalog), Failure> {
        if limits.records == 0 || limits.live_bytes < RECORD_PREFIX {
            return Err(super::protocol("limits", Fault::InvalidInput));
        }
        let mut db = Exclusive::open(filename, OpenMode::Create, MAX_SQL_ROW_BYTES)
            .map_err(|error| failure("sqlite-open", error))?;
        let (catalog, sequence) = db
            .write(|tx| schema::recover(tx, limits))
            .map_err(|error| failure("sqlite-recovery", error))?;
        Ok((
            Self {
                db,
                sequence,
                failure: None,
            },
            catalog,
        ))
    }

    pub(super) const fn sequence(&self) -> u64 {
        self.sequence
    }

    pub(super) fn failure(&self) -> Option<&Failure> {
        self.failure.as_ref()
    }

    pub(super) fn take_failure(&mut self) -> Option<Failure> {
        self.failure.take()
    }

    pub(super) const fn poisoned(&self) -> bool {
        self.db.is_fenced()
    }

    pub(super) fn close(self) -> Result<(), Failure> {
        self.db
            .close()
            .map_err(|error| failure("sqlite-close", error))
    }

    pub(super) fn store(&mut self, row: &Stored, replaced: usize) -> Result<(), Fault> {
        self.commit(row.sequence(), |tx| {
            let record = row.record();
            let (Some(subsystem), Some(key)) = (record.subsystem, record.key) else {
                return Err(Error::fault("record-fields", Fault::InvalidInput));
            };
            if matches!(row.mode(), Mode::Replace) {
                execute(
                    tx,
                    REPLACE,
                    params![record.peer.as_slice(), subsystem, key],
                    replaced,
                )?;
            }
            execute(
                tx,
                INSERT,
                params![
                    row.sequence().to_be_bytes().as_slice(),
                    record.peer.as_slice(),
                    subsystem,
                    key,
                    record.expiry.to_be_bytes().as_slice(),
                    record.value,
                ],
                1,
            )
        })
    }

    pub(super) fn expire(&mut self, rows: &[Stored], sequence: u64, now: u64) -> Result<(), Fault> {
        let expected = rows.iter().filter(|row| row.expiry() < now).count();
        self.commit(sequence, |tx| {
            execute(tx, EXPIRE, [now.to_be_bytes().as_slice()], expected)
        })
    }

    fn commit(
        &mut self,
        next: u64,
        operation: impl FnOnce(&Transaction<'_>) -> Result<(), Error>,
    ) -> Result<(), Fault> {
        let previous = self.sequence;
        if previous.checked_add(1) != Some(next) {
            return Err(Fault::Stale);
        }
        let result = self.db.write(|tx| {
            operation(tx)?;
            schema::advance(tx, previous, next)
        });
        match result {
            Ok(()) => {
                self.sequence = next;
                Ok(())
            }
            Err(error) => {
                let classification = error.classification();
                if error.commit_unknown() {
                    self.failure = Some(failure("sqlite-mutation", error));
                }
                Err(classification)
            }
        }
    }
}

fn failure(stage: &'static str, error: Error) -> Failure {
    Failure {
        stage,
        classification: error.classification(),
        io: Some(io::Error::other(error)),
        cleanup: None,
    }
}

fn execute(
    tx: &Transaction<'_>,
    sql: &str,
    values: impl rusqlite::Params,
    expected: usize,
) -> Result<(), Error> {
    let changed = tx
        .prepare_cached(sql)
        .and_then(|mut statement| statement.execute(values))
        .map_err(|error| Error::sqlite("rows", error))?;
    if changed == expected {
        Ok(())
    } else {
        Err(Error::fault("row-count", Fault::Stale))
    }
}
