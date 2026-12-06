//! Durable NAMESTORE authority on one exclusive SQLite connection.

mod rows;
mod schema;
#[cfg(test)]
mod tests;

use super::Maintenance;
use gnunet_namestore::{Core, Limits, Persistence, Row, critical_type};
pub use gnunet_sqlite_host::Error;
use gnunet_sqlite_host::{Exclusive, OpenMode, SchemaPolicy, SchemaState};
use gnunet_types::Error as Fault;
use std::path::PathBuf;

/// Connection settings shared by the service and database tool.
#[derive(Debug)]
pub struct Options {
    filename: PathBuf,
    limits: Limits,
    initialize: bool,
}

#[derive(Clone, Copy)]
enum OpenFor {
    Service,
    Offline(Maintenance),
}

impl OpenFor {
    const fn file(self, configured: bool) -> OpenMode {
        if configured || matches!(self, Self::Offline(_)) {
            OpenMode::Create
        } else {
            OpenMode::Existing
        }
    }

    const fn schema(self, configured: bool) -> SchemaPolicy {
        if configured {
            return SchemaPolicy::Initialize;
        }
        match self {
            Self::Service => SchemaPolicy::Require,
            Self::Offline(Maintenance::Open) => SchemaPolicy::AllowVacant,
            Self::Offline(Maintenance::Initialize | Maintenance::Reset) => SchemaPolicy::Initialize,
        }
    }
}

struct Opened {
    db: Exclusive,
    state: Option<State>,
}

struct State {
    generation: u64,
    rows: Vec<Row>,
}

impl Options {
    pub(super) fn new(filename: PathBuf, limits: Limits, initialize: bool) -> Result<Self, Error> {
        limits
            .validate()
            .map_err(|error| Error::fault("limits", error))?;
        if !filename.is_absolute() || filename.file_name().is_none() {
            return Err(Error::fault("path", Fault::InvalidInput));
        }
        Ok(Self {
            filename,
            limits,
            initialize,
        })
    }

    /// Recover authority while retaining the connection's exclusive writer lock.
    ///
    /// # Errors
    /// Fails if the original database cannot be opened, recovered, or exclusively held.
    pub fn recover(self) -> Result<(Inventory, Owner), Error> {
        let Opened { db, state } = self.open(OpenFor::Service)?;
        let state = state.ok_or_else(|| Error::fault("initialization-disabled", Fault::Storage))?;
        Ok((
            Inventory {
                limits: self.limits,
                rows: state.rows,
            },
            Owner {
                db,
                generation: state.generation,
            },
        ))
    }

    pub(super) fn maintain(self, action: Maintenance) -> Result<(), Error> {
        let Opened { db, state } = self.open(OpenFor::Offline(action))?;
        if !matches!(action, Maintenance::Reset)
            && let Some(state) = state
        {
            Inventory {
                limits: self.limits,
                rows: state.rows,
            }
            .into_core()?;
        }
        db.close()
    }

    fn open(&self, purpose: OpenFor) -> Result<Opened, Error> {
        // SQLite counts complete serialized rows and schema entries, including
        // the fixed-width key, serial and type information, against this bound.
        let row_bytes =
            self.limits.label_bytes + self.limits.record_bytes + self.limits.hint_bytes + 4096;
        let mut db = Exclusive::open(&self.filename, purpose.file(self.initialize), row_bytes)?;
        let state = db.write(|tx| {
            let status = schema::SCHEMA.ensure(tx, purpose.schema(self.initialize))?;
            let generation = match status {
                SchemaState::Vacant => return Ok(None),
                SchemaState::Created => schema::initialize(tx)?,
                SchemaState::Present => schema::generation(tx)?,
            };
            if matches!(purpose, OpenFor::Offline(Maintenance::Reset)) {
                let generation = if status == SchemaState::Present {
                    tx.execute("DELETE FROM inventory", [])
                        .map_err(|error| Error::sqlite("reset", error))?;
                    schema::advance(tx, generation)?
                } else {
                    generation
                };
                return Ok(Some(State {
                    generation,
                    rows: Vec::new(),
                }));
            }
            Ok(Some(State {
                generation,
                rows: rows::load(tx, self.limits)?,
            }))
        })?;
        Ok(Opened { db, state })
    }
}

/// Rows transferable from the original blocking worker to the service.
pub struct Inventory {
    limits: Limits,
    rows: Vec<Row>,
}

impl Inventory {
    /// Construct the task-local inventory with the canonical record registry.
    ///
    /// # Errors
    /// Returns a validation or capacity failure for the recovered authority.
    pub fn into_core(self) -> Result<Core, Error> {
        Core::new(self.limits, self.rows, critical_type)
            .map_err(|error| Error::fault("inventory", error))
    }
}

/// Original writer lease retained by the blocking worker through shutdown.
pub struct Owner {
    db: Exclusive,
    generation: u64,
}

impl Owner {
    /// Last definitely committed generation under the original lease.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Atomically publish the original service plan and advance its generation.
    ///
    /// # Errors
    /// A failed commit that cannot be proved rolled back fences this owner.
    pub fn commit(&mut self, previous: u64, edits: Persistence) -> Result<u64, Error> {
        if self.generation != previous {
            return Err(Error::fault("generation", Fault::Stale));
        }
        let next = self.db.write(|tx| {
            for row in edits.rows_to_persist() {
                rows::apply(
                    tx,
                    edits.kind(),
                    row.map_err(|error| Error::fault("planned-row", error))?,
                )?;
            }
            schema::advance(tx, previous)
        })?;
        self.generation = next;
        Ok(next)
    }

    /// Release the exclusive connection before allowing an immediate restart.
    ///
    /// # Errors
    /// Returns a failure to close the original connection.
    pub fn close(self) -> Result<(), Error> {
        self.db.close()
    }
}
