//! PostgreSQL authority for the service and offline maintenance.

mod rows;

use super::Maintenance;
use gnunet_config::Configuration;
use gnunet_namestore::{Core, Limits, Persistence, Row, critical_type};
pub use gnunet_postgres_host::OperationError as Error;
use gnunet_postgres_host::bigint::{decode_u64, encode_u64};
use gnunet_postgres_host::{BlockingSession, Outcome, Session, Settings};
use gnunet_types::Error as Fault;
use tokio_postgres::Transaction;

const SECTION: &[u8] = b"namestore-postgres";
const WRITER_LOCK: i64 = i64::from_be_bytes(*b"GNUNETNS");
const DDL: &str = include_str!("postgres/schema.sql");
const FORMAT: i16 = 2;

pub(super) type ConfigurationError = Box<dyn std::error::Error>;

/// Checked connection, inventory bounds and database durability policy.
pub struct Options {
    settings: Settings,
    limits: Limits,
    initialize: bool,
    asynchronous: bool,
}

enum OpenFor {
    Service,
    Maintenance(Maintenance),
}

struct Recovered {
    generation: u64,
    statements: rows::Statements,
    rows: Vec<Row>,
}

impl Options {
    pub(super) fn read(config: &Configuration, limits: Limits) -> Result<Self, ConfigurationError> {
        fn flag(
            config: &Configuration,
            name: &[u8],
            default: bool,
        ) -> Result<bool, ConfigurationError> {
            Ok(config.get_optional_yesno(SECTION, name)?.unwrap_or(default))
        }
        Ok(Self {
            settings: Settings::read_with_default(config, SECTION, b"postgres:///gnunet")?,
            limits,
            initialize: flag(config, b"INIT_ON_CONNECT", true)?,
            asynchronous: flag(config, b"ASYNC_COMMIT", false)?,
        })
    }

    /// Acquire the writer lease and recover the validated authority inventory.
    ///
    /// # Errors
    /// Returns the original connection, storage or inventory-load failure.
    pub async fn recover(self) -> Result<(Core, Owner), Error> {
        let (session, recovered) = Session::open(&self.settings, WRITER_LOCK, async |db| {
            self.initialize(db, OpenFor::Service).await
        })
        .await?;
        let inventory = self.inventory(recovered.rows)?;
        Ok((
            inventory,
            Owner {
                session,
                generation: recovered.generation,
                statements: recovered.statements,
                asynchronous: self.asynchronous,
            },
        ))
    }

    pub(super) fn maintain(self, action: Maintenance) -> Result<(), Error> {
        let (mut session, recovered) =
            BlockingSession::open(&self.settings, WRITER_LOCK, async |db| {
                self.initialize(db, OpenFor::Maintenance(action)).await
            })?;
        match action {
            Maintenance::Open | Maintenance::Initialize => {
                let _checked = self.inventory(recovered.rows)?;
            }
            Maintenance::Reset => {
                let original = recovered.generation;
                let next = next_generation(original)?;
                session.write(async |db| {
                    db.execute("DELETE FROM gnunet_rust_namestore_v1.rows", &[])
                        .await
                        .map_err(|error| Error::database("reset", error))?;
                    advance(db, original, next).await?;
                    Ok(Outcome::Changed(()))
                })?;
            }
        }
        session.close()
    }

    fn inventory(&self, rows: Vec<Row>) -> Result<Core, Error> {
        Core::new(self.limits, rows, critical_type).map_err(|error| Error::new("inventory", error))
    }

    async fn initialize(
        &self,
        db: &Transaction<'_>,
        purpose: OpenFor,
    ) -> Result<Outcome<Recovered>, Error> {
        db.batch_execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .await
            .map_err(|error| Error::database("recovery-snapshot", error))?;
        let exists = db
            .query_one(
                "SELECT pg_catalog.to_regnamespace('gnunet_rust_namestore_v1') IS NOT NULL",
                &[],
            )
            .await
            .map_err(|error| Error::database("inspect-schema", error))?
            .try_get::<_, bool>(0)
            .map_err(|error| Error::database("schema-result", error))?;
        if !exists {
            if matches!(
                purpose,
                OpenFor::Service | OpenFor::Maintenance(Maintenance::Open)
            ) && !self.initialize
            {
                return Err(Error::new("initialization-disabled", Fault::Storage));
            }
            db.batch_execute(DDL)
                .await
                .map_err(|error| Error::database("create-schema", error))?;
            db.execute(
                "INSERT INTO gnunet_rust_namestore_v1.version VALUES (true, $1, $2)",
                &[&FORMAT, &encode_u64(1)],
            )
            .await
            .map_err(|error| Error::database("create-version", error))?;
        }
        let generation = read_generation(db).await?;
        // Verify actual row catalog and write permissions before readiness.
        let statements = rows::prepare(db).await?;
        let rows = if !matches!(purpose, OpenFor::Maintenance(Maintenance::Reset)) {
            rows::load(db, self.limits).await?
        } else {
            Vec::new()
        };
        let opened = Recovered {
            generation,
            statements,
            rows,
        };
        Ok(if exists {
            Outcome::Unchanged(opened)
        } else {
            Outcome::Changed(opened)
        })
    }
}

/// Exclusive PostgreSQL lease. The original worker keeps it through shutdown.
pub struct Owner {
    session: Session,
    generation: u64,
    statements: rows::Statements,
    asynchronous: bool,
}

impl Owner {
    /// Last definitely acknowledged SQL generation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// End an orderly write lease before permitting an immediate restart.
    ///
    /// # Errors
    /// Returns an original session failure or a lost lease.
    pub async fn close(self) -> Result<(), Error> {
        self.session.close().await
    }

    /// Commit physical row mutations and generation in one SQL transaction.
    ///
    /// # Errors
    /// Returns the original operation failure and preserves unknown COMMIT exposure.
    pub async fn commit(&mut self, previous: u64, edits: Persistence) -> Result<u64, Error> {
        if previous != self.generation {
            return Err(Error::new("generation", Fault::Stale));
        }
        let next = next_generation(previous)?;
        let statements = &self.statements;
        let asynchronous = self.asynchronous;
        self.session
            .write(async |db| {
                if asynchronous {
                    db.batch_execute("SET LOCAL synchronous_commit = off")
                        .await
                        .map_err(|error| Error::database("asynchronous-commit", error))?;
                }
                for row in edits.rows_to_persist() {
                    rows::apply(
                        db,
                        statements,
                        edits.kind(),
                        row.map_err(|error| Error::new("planned-row", error))?,
                    )
                    .await?;
                }
                advance(db, previous, next).await?;
                Ok(Outcome::Changed(()))
            })
            .await?;
        self.generation = next;
        Ok(next)
    }
}

fn next_generation(current: u64) -> Result<u64, Error> {
    current
        .checked_add(1)
        .ok_or_else(|| Error::new("generation-overflow", Fault::Overflow))
}

async fn read_generation(db: &Transaction<'_>) -> Result<u64, Error> {
    let row = db
        .query_one(
            "SELECT format, generation FROM gnunet_rust_namestore_v1.version WHERE owned",
            &[],
        )
        .await
        .map_err(|error| Error::database("load-generation", error))?;
    let format = row
        .try_get::<_, i16>(0)
        .map_err(|error| Error::database("version", error))?;
    let generation = decode_u64(
        row.try_get::<_, i64>(1)
            .map_err(|error| Error::database("generation", error))?,
    );
    if format != FORMAT || generation == 0 {
        return Err(Error::new("schema-version", Fault::Storage));
    }
    Ok(generation)
}

async fn advance(db: &Transaction<'_>, previous: u64, next: u64) -> Result<(), Error> {
    let old = encode_u64(previous);
    let new = encode_u64(next);
    let updated = db.execute("UPDATE gnunet_rust_namestore_v1.version SET generation = $1 WHERE owned AND format = $2 AND generation = $3", &[&new, &FORMAT, &old])
        .await.map_err(|error| Error::database("advance", error))?;
    if updated != 1 {
        return Err(Error::new("generation-conflict", Fault::Stale));
    }
    Ok(())
}
