//! Explicit original SECRETSharing endpoint and bounded decrypt deployment.
use crate::{Cause, Mode};
use gnunet_config::Configuration;
use gnunet_secretsharing_host::Limits;
use gnunet_service_runtime::{
    credentials::UnixAccess,
    service::{ServiceOptions, ShutdownMode},
    service_options,
};
use gnunet_wire::official::secretsharing::IndexOrder;
use std::time::Duration;
const POLICY: &[u8] = b"secretsharing-service-rust";
const COOPERATIVE_DECRYPTION: &[u8] = b"COOPERATIVE_DECRYPTION";

fn yesno(
    c: &Configuration,
    section: &[u8],
    key: &[u8],
    default: bool,
) -> Result<bool, gnunet_config::Error> {
    c.get_optional_yesno(section, key)
        .map(|value| value.unwrap_or(default))
}

fn number(c: &Configuration, key: &[u8], default: usize) -> Result<usize, Cause> {
    Ok(c.get_optional_number(POLICY, key)?
        .map(usize::try_from)
        .transpose()?
        .unwrap_or(default))
}
fn bytes(c: &Configuration, key: &[u8], default: usize) -> Result<usize, Cause> {
    Ok(c.get_optional_size(POLICY, key)?
        .map(usize::try_from)
        .transpose()?
        .unwrap_or(default))
}
fn time(c: &Configuration, key: &[u8], default: Duration) -> Result<Duration, Cause> {
    let us = c
        .get_optional_time(POLICY, key)?
        .unwrap_or(u64::try_from(default.as_micros())?);
    let value = Duration::from_micros(us);
    if us == 0 || us == u64::MAX || std::time::Instant::now().checked_add(value).is_none() {
        return Err("SECRETSHARING requires finite representable original lifetimes".into());
    }
    Ok(value)
}
pub(super) struct Settings {
    pub native: Limits,
    pub cooperative_resolver: Option<gnunet_resolver_broker::Limits>,
    pub access: UnixAccess,
    pub options: ServiceOptions,
    pub shutdown_grace: Duration,
}
impl Settings {
    pub fn read(c: &Configuration, mode: Mode) -> Result<Self, Cause> {
        let d = Limits::default();
        let mut decrypt = d.decrypt;
        let frame_bytes = bytes(c, b"FRAME_BYTES", d.frame_bytes)?;
        decrypt.frame_bytes = frame_bytes;
        decrypt.peers = number(c, b"MAX_PEERS", decrypt.peers)?;
        decrypt.retained_bytes = bytes(c, b"NATIVE_RETAINED_BYTES", decrypt.retained_bytes)?;
        decrypt.math.participants = number(c, b"MATH_PARTICIPANTS", decrypt.math.participants)?;
        decrypt.math.retained_bytes =
            bytes(c, b"MATH_RETAINED_BYTES", decrypt.math.retained_bytes)?;
        decrypt.math.units_per_turn = u16::try_from(number(
            c,
            b"WORK_UNITS",
            usize::from(decrypt.math.units_per_turn),
        )?)?;
        let index_order = match c.get(POLICY, b"INDEX_ORDER").unwrap_or(b"native") {
            v if v.eq_ignore_ascii_case(b"native") => IndexOrder::native(),
            v if v.eq_ignore_ascii_case(b"little") => IndexOrder::Little,
            v if v.eq_ignore_ascii_case(b"big") => IndexOrder::Big,
            _ => return Err("INDEX_ORDER must explicitly select native, little or big".into()),
        };
        let native = Limits {
            clients: number(c, b"MAX_CLIENTS", d.clients)?,
            operations: number(c, b"MAX_OPERATIONS", d.operations)?,
            operation_bytes: bytes(c, b"OPERATION_BYTES", d.operation_bytes)?,
            total_retained_bytes: bytes(c, b"TOTAL_RETAINED_BYTES", d.total_retained_bytes)?,
            frame_bytes,
            io_slice_bytes: bytes(c, b"IO_SLICE_BYTES", d.io_slice_bytes)?,
            first_input: time(c, b"FIRST_INPUT", d.first_input)?,
            partial_input: time(c, b"PARTIAL_INPUT", d.partial_input)?,
            operation: time(c, b"OPERATION_TIMEOUT", d.operation)?,
            output: time(c, b"OUTPUT_TIMEOUT", d.output)?,
            index_order,
            decrypt,
        };
        native.validate()?;
        let cooperative_resolver = if yesno(c, POLICY, COOPERATIVE_DECRYPTION, true)? {
            let defaults = gnunet_resolver_broker::Limits::default();
            Some(gnunet_resolver_broker::Limits {
                max_frame_bytes: bytes(c, b"RESOLVER_FRAME_BYTES", defaults.max_frame_bytes)?,
                io_chunk_bytes: bytes(c, b"RESOLVER_IO_SLICE_BYTES", defaults.io_chunk_bytes)?,
                max_queued_frames: number(
                    c,
                    b"RESOLVER_OUTPUT_FRAMES",
                    defaults.max_queued_frames,
                )?,
            })
        } else {
            None
        };
        Ok(Self {
            native,
            cooperative_resolver,
            access: UnixAccess {
                match_uid: yesno(c, mode.section(), b"UNIX_MATCH_UID", cfg!(unix))?,
                match_gid: yesno(c, mode.section(), b"UNIX_MATCH_GID", cfg!(unix))?,
            },
            options: service_options(c, mode.section(), ShutdownMode::Immediate)?,
            shutdown_grace: time(c, b"SHUTDOWN_GRACE", Duration::from_secs(10))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cooperative_decryption_defaults_to_enabled_and_requires_yes_or_no() -> Result<(), Cause> {
        let mut config = Configuration::default();
        assert!(
            Settings::read(&config, Mode)?
                .cooperative_resolver
                .is_some()
        );
        config.set_value(POLICY, COOPERATIVE_DECRYPTION, Some(b"no"))?;
        config.set_value(POLICY, b"RESOLVER_OUTPUT_FRAMES", Some(b"invalid"))?;
        assert!(
            Settings::read(&config, Mode)?
                .cooperative_resolver
                .is_none()
        );
        config.set_value(POLICY, COOPERATIVE_DECRYPTION, Some(b"YES"))?;
        assert!(Settings::read(&config, Mode).is_err());
        config.set_value(POLICY, b"RESOLVER_OUTPUT_FRAMES", None)?;
        assert!(
            Settings::read(&config, Mode)?
                .cooperative_resolver
                .is_some()
        );
        config.set_value(POLICY, COOPERATIVE_DECRYPTION, Some(b"true"))?;
        let error = Settings::read(&config, Mode)
            .err()
            .ok_or("invalid cooperative decryption setting admitted")?;
        assert!(matches!(
            error.downcast_ref::<gnunet_config::Error>(),
            Some(gnunet_config::Error::InvalidValue)
        ));
        Ok(())
    }
}
