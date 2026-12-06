//! Shared configuration bounds for native NAT work.
use gnunet_config::Configuration;
use gnunet_types::Error as Fault;
use std::time::Duration;
use tokio::time::Instant;

const MAX_COUNT: usize = 65536;
const DEFAULT_JOBS: usize = 256;
const DEFAULT_JOB_TIMEOUT_MICROS: u64 = 30_000_000;
#[cfg(feature = "reversal")]
const DEFAULT_HELPERS: usize = 256;

pub(crate) fn jobs<E: From<gnunet_config::Error> + From<Fault>>(
    c: &Configuration,
) -> Result<usize, E> {
    number(c, b"MAX_JOBS", DEFAULT_JOBS)
}

#[cfg(feature = "reversal")]
pub(crate) fn helper_limits<E: From<gnunet_config::Error> + From<Fault>>(
    c: &Configuration,
) -> Result<crate::helpers::Limits, E> {
    Ok(crate::helpers::Limits {
        children: number::<E>(c, b"MAX_HELPERS", DEFAULT_HELPERS)?,
        ..crate::helpers::Limits::default()
    })
}

pub(crate) fn job_timeout<E: From<gnunet_config::Error> + From<Fault>>(
    c: &Configuration,
) -> Result<Duration, E> {
    time(c, b"nat-rust", b"JOB_TIMEOUT", DEFAULT_JOB_TIMEOUT_MICROS)
}

pub(crate) fn time<E: From<gnunet_config::Error> + From<Fault>>(
    c: &Configuration,
    section: &[u8],
    key: &[u8],
    default: u64,
) -> Result<Duration, E> {
    let n = c.get_optional_time(section, key)?.unwrap_or(default);
    Ok(validate_duration(Duration::from_micros(n))?)
}
pub(crate) fn number<E: From<gnunet_config::Error> + From<Fault>>(
    c: &Configuration,
    key: &[u8],
    default: usize,
) -> Result<usize, E> {
    let n = c
        .get_optional_number(b"nat-rust", key)?
        .map(usize::try_from)
        .transpose()
        .map_err(|_| Fault::Overflow)?
        .unwrap_or(default);
    Ok(validate_count(n)?)
}

pub(crate) fn validate_duration(value: Duration) -> Result<Duration, Fault> {
    if !(1..u128::from(u64::MAX)).contains(&value.as_micros())
        || Instant::now().checked_add(value).is_none()
    {
        return Err(Fault::InvalidInput);
    }
    Ok(value)
}

pub(crate) fn validate_count(value: usize) -> Result<usize, Fault> {
    if !(1..=MAX_COUNT).contains(&value) {
        return Err(Fault::Capacity);
    }
    Ok(value)
}
