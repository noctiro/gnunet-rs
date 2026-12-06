//! Official configuration and bounded SETU service resources.
use gnunet_config::Configuration;
use gnunet_service_runtime::{
    credentials::UnixAccess,
    service::{ServiceOptions, ShutdownMode},
    service_options,
};
use gnunet_setu::{service, set, union, wire};
use std::{error::Error, time::Duration};
fn number(c: &Configuration, key: &[u8], default: usize) -> Result<usize, Box<dyn Error>> {
    Ok(c.get_optional_number(b"setu-rust", key)?
        .map(usize::try_from)
        .transpose()?
        .unwrap_or(default))
}
fn size(c: &Configuration, key: &[u8], default: usize) -> Result<usize, Box<dyn Error>> {
    Ok(c.get_optional_size(b"setu-rust", key)?
        .map(usize::try_from)
        .transpose()?
        .unwrap_or(default))
}
fn micros(c: &Configuration, key: &[u8], default: u64) -> Result<u64, Box<dyn Error>> {
    let value = c.get_optional_time(b"setu-rust", key)?.unwrap_or(default);
    if value == 0
        || value == u64::MAX
        || std::time::Instant::now()
            .checked_add(Duration::from_micros(value))
            .is_none()
    {
        return Err("SETU time bound must be finite, nonzero and representable".into());
    }
    Ok(value)
}
/// Checked native SETU configuration.
pub struct Settings {
    pub(super) core: service::Limits,
    pub(super) abi: wire::Abi,
    pub(super) access: UnixAccess,
    pub(super) options: ServiceOptions,
    pub(super) shutdown_grace: Duration,
    pub(super) native: crate::server::Limits,
    pub(super) cadet: gnunet_cadet_host::Limits,
}
impl Settings {
    /// Read the official listener settings and native resource policy.
    ///
    /// # Errors
    /// Returns an error for invalid configuration or incompatible limits.
    pub fn read(c: &Configuration) -> Result<Self, Box<dyn Error>> {
        let d = service::Limits::default();
        let set = set::Limits {
            elements: number(c, b"MAX_SET_ELEMENTS", d.set.elements)?,
            bytes: size(c, b"MAX_SET_BYTES", d.set.bytes)?,
        };
        let union = union::Limits {
            elements: number(c, b"MAX_UNION_ELEMENTS", d.union.elements)?,
            received_bytes: size(c, b"MAX_RECEIVED_BYTES", d.union.received_bytes)?,
            ibf_buckets: number(c, b"MAX_IBF_BUCKETS", d.union.ibf_buckets)?,
            rounds: u16::try_from(number(c, b"MAX_ROUNDS", usize::from(d.union.rounds))?)?,
            output_frames: number(c, b"MAX_UNION_OUTPUT_FRAMES", d.union.output_frames)?,
            output_bytes: size(c, b"MAX_UNION_OUTPUT_BYTES", d.union.output_bytes)?,
            results: number(c, b"MAX_RESULTS", d.union.results)?,
            received_records: number(c, b"MAX_RECEIVED_RECORDS", d.union.received_records)?,
        };
        let core = service::Limits {
            clients: number(c, b"MAX_CLIENTS", d.clients)?,
            operations: number(c, b"MAX_OPERATIONS", d.operations)?,
            set,
            union,
        };
        if !(1..=1024).contains(&core.clients) || !(1..=4096).contains(&core.operations) {
            return Err("invalid SETU client/operation bounds".into());
        }
        let nd = crate::server::Limits::default();
        let native = crate::server::Limits {
            clients: core.clients,
            ports: number(c, b"MAX_CADET_PORTS", nd.ports)?,
            channels: number(c, b"MAX_CADET_CHANNELS", nd.channels)?,
            frame_bytes: size(c, b"FRAME_BYTES", nd.frame_bytes)?,
            io_slice_bytes: size(c, b"IO_SLICE_BYTES", nd.io_slice_bytes)?,
            output_frames: number(c, b"MAX_CLIENT_OUTPUT_FRAMES", nd.output_frames)?,
            output_bytes: size(c, b"MAX_CLIENT_OUTPUT_BYTES", nd.output_bytes)?,
            operation_lifetime: Duration::from_micros(micros(
                c,
                b"OPERATION_LIFETIME",
                300_000_000,
            )?),
            retirement_grace: Duration::from_micros(micros(c, b"RETIREMENT_GRACE", 5_000_000)?),
        };
        if !(1..=1024).contains(&native.ports)
            || !(1..=4096).contains(&native.channels)
            || native.channels < core.operations
            || native.ports < core.clients
        {
            return Err(
                "CADET port/channel capacities must cover admitted SETU clients/operations".into(),
            );
        }
        let cd = gnunet_cadet_host::Limits::default();
        let cadet = gnunet_cadet_host::Limits {
            frame_bytes: size(c, b"CADET_FRAME_BYTES", cd.frame_bytes)?,
            io_slice_bytes: size(c, b"CADET_IO_SLICE_BYTES", cd.io_slice_bytes)?,
            max_payload_bytes: size(c, b"CADET_PAYLOAD_BYTES", cd.max_payload_bytes)?,
            max_send_credit: u32::try_from(number(
                c,
                b"CADET_SEND_CREDIT",
                cd.max_send_credit as usize,
            )?)?,
        };
        let native_abi = wire::Abi::native();
        let abi = wire::Abi {
            order: match c.get(b"setu-rust", b"NATIVE_BYTE_ORDER") {
                None => native_abi.order,
                Some(b"little" | b"LITTLE") => wire::Order::Little,
                Some(b"big" | b"BIG") => wire::Order::Big,
                Some(_) => return Err("NATIVE_BYTE_ORDER must be little or big".into()),
            },
            align64: u8::try_from(number(
                c,
                b"NATIVE_ALIGN64",
                usize::from(native_abi.align64),
            )?)?,
        };
        abi.validate()?;
        native.validate()?;
        let yes = |key: &[u8]| {
            c.get_optional_yesno(b"setu", key)
                .map(|v| v.unwrap_or(false))
        };
        Ok(Self {
            core,
            abi,
            access: UnixAccess {
                match_uid: yes(b"UNIX_MATCH_UID")?,
                match_gid: yes(b"UNIX_MATCH_GID")?,
            },
            options: service_options(c, b"setu", ShutdownMode::Soft)?,
            shutdown_grace: Duration::from_micros(micros(c, b"SHUTDOWN_GRACE", 10_000_000)?),
            native,
            cadet,
        })
    }

    /// Local listener access and accepted-connection policy.
    #[must_use]
    pub const fn access(&self) -> UnixAccess {
        self.access
    }

    /// Configured graceful stop mode for this service.
    #[must_use]
    pub const fn shutdown(&self) -> ShutdownMode {
        self.options.shutdown
    }

    /// Maximum drain time after the first soft stop request.
    #[must_use]
    pub const fn shutdown_grace(&self) -> Duration {
        self.shutdown_grace
    }
}
