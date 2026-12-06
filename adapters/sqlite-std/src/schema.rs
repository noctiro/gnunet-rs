use crate::{Error, Fault};
use rusqlite::Transaction;

/// How a service may handle a new database.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchemaPolicy {
    /// Require the current service schema.
    Require,
    /// Create the service schema in an empty database.
    Initialize,
    /// Leave an empty database uninitialized.
    AllowVacant,
}

/// Schema state under the original writer lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchemaState {
    /// The current schema was verified.
    Present,
    /// The tables and version were created in the caller's transaction.
    Created,
    /// The unopened schema is empty.
    Vacant,
}

/// Service format marker, version and exact SQLite object definitions.
///
/// Definitions are fixed schema SQL in creation order, one object per
/// statement. SQLite's implicit autoindexes are not counted as definitions.
pub struct Schema {
    application: i32,
    version: i32,
    definitions: &'static [&'static str],
}

impl Schema {
    /// Describe a service's database in the order its objects are created.
    #[must_use]
    pub const fn new(
        application: [u8; 4],
        version: i32,
        definitions: &'static [&'static str],
    ) -> Self {
        Self {
            application: i32::from_be_bytes(application),
            version,
            definitions,
        }
    }

    /// Verify the schema or initialize a vacant one under the writer lease.
    ///
    /// If created, write any required initial service rows in the same
    /// transaction before it commits.
    ///
    /// # Errors
    /// Refuses foreign, incomplete or unsupported schemas.
    pub fn ensure(&self, tx: &Transaction<'_>, policy: SchemaPolicy) -> Result<SchemaState, Error> {
        let inspect = |error| Error::sqlite("inspect-schema", error);
        let application: i32 = tx
            .pragma_query_value(None, "application_id", |row| row.get(0))
            .map_err(inspect)?;
        let version: i32 = tx
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(inspect)?;
        if application == 0 && version == 0 {
            let occupied: bool = tx
                .query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema)", [], |row| {
                    row.get(0)
                })
                .map_err(inspect)?;
            if occupied {
                return Err(Error::fault("schema-ownership", Fault::Storage));
            }
            return match policy {
                SchemaPolicy::Require => {
                    Err(Error::fault("initialization-disabled", Fault::Storage))
                }
                SchemaPolicy::AllowVacant => Ok(SchemaState::Vacant),
                SchemaPolicy::Initialize => self.create(tx),
            };
        }
        if application != self.application || version != self.version {
            return Err(Error::fault("schema-ownership", Fault::Storage));
        }

        let mut statement = tx
            .prepare("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL")
            .map_err(inspect)?;
        let mut rows = statement.query([]).map_err(inspect)?;
        let mut seen = vec![false; self.definitions.len()];
        while let Some(row) = rows.next().map_err(inspect)? {
            let sql = row.get_ref(0).map_err(inspect)?;
            let index = self
                .definitions
                .iter()
                .position(|definition| {
                    sql == rusqlite::types::ValueRef::Text(definition.as_bytes())
                })
                .ok_or_else(|| Error::fault("schema-ownership", Fault::Storage))?;
            if std::mem::replace(&mut seen[index], true) {
                return Err(Error::fault("schema-ownership", Fault::Storage));
            }
        }
        if seen.into_iter().all(|entry| entry) {
            Ok(SchemaState::Present)
        } else {
            Err(Error::fault("schema-ownership", Fault::Storage))
        }
    }

    fn create(&self, tx: &Transaction<'_>) -> Result<SchemaState, Error> {
        let create = |error| Error::sqlite("create-schema", error);
        for definition in self.definitions {
            tx.execute(definition, []).map_err(create)?;
        }
        tx.pragma_update(None, "application_id", self.application)
            .map_err(create)?;
        tx.pragma_update(None, "user_version", self.version)
            .map_err(create)?;
        Ok(SchemaState::Created)
    }
}
