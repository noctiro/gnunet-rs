//! Configuration shared by standalone and colocated TRANSPORT sessions.
use super::{bootstrap::Failure, resources, schedule};
use gnunet_config::{Configuration, ProcessEnvironment, parse_relative_time_checked};
use gnunet_transport::dv;
use gnunet_transport_dv_runtime_host as actor;
use gnunet_types::{Duration as Micros, Error};
use gnunet_wire::official::{HEADER_LEN, MAX_MESSAGE_SIZE};
use std::{
    num::NonZeroUsize,
    path::{Component, Path, PathBuf},
    time::Duration,
};
const SECTION: &[u8] = b"transport-rust";

/// Native deadlines for the session's PILS source and work.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// Maximum lifetime of an attached PILS source.
    pub source: Duration,
    /// Time allowed for the source to provide its initial identity.
    pub initial: Duration,
    /// Time allowed to finish reading a partial incoming frame.
    pub input: Duration,
    /// Maximum time allowed to retire a cancelled write.
    pub retirement: Duration,
    /// Maximum lifetime of a session operation.
    pub operation: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            source: Duration::from_hours(24),
            initial: Duration::from_secs(30),
            input: Duration::from_secs(10),
            retirement: Duration::from_secs(2),
            operation: Duration::from_secs(60),
        }
    }
}

impl Timing {
    /// Read the finite, positive deadline budgets from `[transport-rust]`.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed or unrepresentable budgets.
    pub fn read(c: &Configuration) -> Result<Self, Failure> {
        let defaults = Self::default();
        Ok(Self {
            source: duration(c, b"PILS_SOURCE_LIFETIME", defaults.source)?,
            initial: duration(c, b"PILS_INITIAL_LIFETIME", defaults.initial)?,
            input: duration(c, b"PILS_INPUT_LIFETIME", defaults.input)?,
            retirement: duration(c, b"PILS_RETIREMENT", defaults.retirement)?,
            operation: duration(c, b"OPERATION_LIFETIME", defaults.operation)?,
        })
    }
}

/// Read a native budget from `[transport-rust]` in finite positive microseconds.
///
/// # Errors
///
/// Returns an error if the option is malformed or not representable as a native deadline.
pub fn duration(c: &Configuration, key: &[u8], default: Duration) -> Result<Duration, Failure> {
    let value = c
        .get(SECTION, key)
        .map(parse_relative_time_checked)
        .transpose()?
        .map(Duration::from_micros)
        .unwrap_or(default);
    if !(1..u128::from(u64::MAX)).contains(&value.as_micros())
        || tokio::time::Instant::now().checked_add(value).is_none()
    {
        return Err("TRANSPORT native budgets must be finite, positive and representable".into());
    }
    Ok(value)
}

/// One qualified worker root plus fixed source metadata/shared plaintext policy.
pub struct Policy {
    /// Independently marked Rust-owned public DV ledger, never a C directory.
    pub store: PathBuf,
    /// Actual provider's permanent record quota (LEARN and BOX combined).
    pub records: usize,
    /// Actual one-source Actor RAM/CPU/native budgets.
    pub actor: actor::Limits,
    /// Caller-owned fixed metadata and shared plaintext buffers.
    pub pools: resources::Policy,
    /// Bounded original physical/DV/FC bridge metadata.
    pub bridge: crate::Limits,
    /// Actual durable-range/probe/verified-LEARN scheduling policy.
    pub scheduler: schedule::Limits,
    /// Fair actual composition transitions per caller poll.
    pub quantum: NonZeroUsize,
}
fn count(
    c: &Configuration,
    key: &[u8],
    default: usize,
    min: usize,
    max: usize,
) -> Result<usize, Failure> {
    let value = c
        .get_optional_number(SECTION, key)?
        .map(usize::try_from)
        .transpose()?
        .unwrap_or(default);
    if !(min..=max).contains(&value) {
        return Err(Error::InvalidInput.into());
    }
    Ok(value)
}

fn is_ledger_root(path: &Path) -> bool {
    path.is_absolute()
        && path.file_name().is_some()
        && !path.components().any(|part| part == Component::ParentDir)
}

impl Policy {
    /// Read finite limits, defaulting the DV ledger to `$GNUNET_DATA_HOME/transport-rust-dv`.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid settings or overlapping DV and stamp ledger roots.
    pub fn read(c: &Configuration, stamp: &Path, operation: Duration) -> Result<Self, Failure> {
        Self::read_with(c, stamp, operation, || {
            Ok(c.expand_absolute_filename(
                b"$GNUNET_DATA_HOME/transport-rust-dv",
                &ProcessEnvironment,
            )?)
        })
    }

    /// Read finite limits, using the node's DV ledger path when `DV_STORE` is absent.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid settings or overlapping DV and stamp ledger roots.
    pub fn read_with_default(
        c: &Configuration,
        stamp: &Path,
        default_store: PathBuf,
        operation: Duration,
    ) -> Result<Self, Failure> {
        Self::read_with(c, stamp, operation, || Ok(default_store))
    }

    fn read_with(
        c: &Configuration,
        stamp: &Path,
        operation: Duration,
        default: impl FnOnce() -> Result<PathBuf, Failure>,
    ) -> Result<Self, Failure> {
        let expanded = match c.get(SECTION, b"DV_STORE") {
            Some(raw) => c.expand_absolute_filename(raw, &ProcessEnvironment)?,
            None => default()?,
        };
        if !is_ledger_root(&expanded)
            || !is_ledger_root(stamp)
            || expanded.starts_with(stamp)
            || stamp.starts_with(&expanded)
        {
            return Err(Error::InvalidInput.into());
        }
        let neighbours = count(c, b"DV_NEIGHBOURS", 64, 1, 1024)?;
        let inputs = count(c, b"DV_INPUTS", 16, 1, 256)?;
        let outputs = count(c, b"DV_OUTPUTS", 16, 1, 256)?;
        let frame_bytes = count(
            c,
            b"DV_FRAME_BYTES",
            MAX_MESSAGE_SIZE,
            dv::BOX_PREFIX + dv::PAYLOAD_PREFIX + HEADER_LEN,
            MAX_MESSAGE_SIZE,
        )?;
        let quantum =
            NonZeroUsize::new(count(c, b"DV_QUANTUM", 8, 1, 64)?).ok_or(Error::InvalidInput)?;
        let probe_slots = count(c, b"DV_PROBES", 8, 1, 64)?;
        let route_slots = count(c, b"DV_ROUTES", 192, 1, 4096)?;
        let materials = count(c, b"DV_MATERIALS", 16, 1, 256)?;
        let plaintext = count(
            c,
            b"DV_PLAINTEXT_LOANS",
            4,
            1,
            resources::MAX_PLAINTEXT_BUFFERS,
        )?;
        let replay_peers = count(c, b"DV_REPLAY_PEERS", 128, 1, 4096)?;
        let replay_nonces = count(c, b"DV_REPLAY_NONCES", 4096, 1, 262144)?;
        let source_slots = count(c, b"DV_SOURCE_SLOTS", 64, 1, 4096)?;
        let records = count(c, b"DV_STORE_RECORDS", 8192, 1, 1_000_000)?;
        let bytes = count(c, b"DV_BYTES", 1024 * 1024, frame_bytes, 64 * 1024 * 1024)?;
        let micros = u64::try_from(operation.as_micros()).map_err(|_| Error::Overflow)?;
        let limits = actor::Limits {
            inputs,
            outputs,
            neighbours,
            bytes,
            frame_bytes,
            quantum: quantum.get(),
            operation: Micros(micros),
            native_operation: operation,
            ..Default::default()
        };
        let scheduler = schedule::Limits {
            neighbours,
            probes: probe_slots,
            learns: inputs,
            forwards: outputs,
            quantum: quantum.get(),
            range_operation: operation,
            probe_lifetime: operation,
            ..Default::default()
        };
        Ok(Self {
            store: expanded,
            records,
            actor: limits,
            pools: resources::Policy {
                routes: route_slots,
                probes: probe_slots,
                sources: source_slots,
                send_materials: materials,
                receive_materials: materials,
                replay_peers,
                replay_nonces,
                plaintext_buffers: plaintext,
                frame_bytes,
                max_total_bytes: 8 * 1024 * 1024,
            },
            bridge: crate::Limits {
                neighbours,
                outputs,
                finished: inputs,
                paths: route_slots,
            },
            scheduler,
            quantum,
        })
    }
}

#[cfg(test)]
mod tests;
