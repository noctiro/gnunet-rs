use super::WallTime;
use std::{
    io,
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) fn wall_time() -> io::Result<WallTime> {
    let (seconds, micros) = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(value) => (
            i64::try_from(value.as_secs()).map_err(io::Error::other)?,
            i64::from(value.subsec_micros()),
        ),
        Err(error) => {
            let value = error.duration();
            let seconds = i64::try_from(value.as_secs()).map_err(io::Error::other)?;
            if value.subsec_nanos() == 0 {
                (-seconds, 0)
            } else {
                (
                    seconds
                        .checked_neg()
                        .and_then(|s| s.checked_sub(1))
                        .ok_or(io::ErrorKind::InvalidData)?,
                    i64::from((1_000_000_000 - value.subsec_nanos()) / 1000),
                )
            }
        }
    };
    Ok(WallTime { seconds, micros })
}
