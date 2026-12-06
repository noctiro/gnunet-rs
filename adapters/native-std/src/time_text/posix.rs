use std::{ffi::CString, io, mem::MaybeUninit};
/// Native calendar used for bounded byte-oriented formatting.
pub struct Calendar {
    local: Option<libc::tm>,
}

fn checked_seconds<Native: TryFrom<i64>>(seconds: i64) -> io::Result<Native> {
    Native::try_from(seconds).map_err(|_| io::Error::from_raw_os_error(libc::EOVERFLOW))
}

impl Calendar {
    pub(super) fn from_epoch(seconds: i64, utc: bool) -> io::Result<Self> {
        let value: libc::time_t = checked_seconds(seconds)?;
        let mut out = MaybeUninit::uninit();
        #[expect(
            unsafe_code,
            reason = "Reentrant native calendar conversion with valid borrowed input and unique output"
        )]
        // SAFETY: pointers refer to valid time_t and writable tm; null means range failure.
        let result = unsafe {
            if utc {
                libc::gmtime_r(&value, out.as_mut_ptr())
            } else {
                libc::localtime_r(&value, out.as_mut_ptr())
            }
        };
        let local = if result.is_null() {
            None
        } else {
            #[expect(
                unsafe_code,
                reason = "Non-null reentrant calendar result initialized this output tm"
            )]
            // SAFETY: localtime_r/gmtime_r returned our initialized output pointer.
            Some(unsafe { out.assume_init() })
        };
        Ok(Self { local })
    }
    /// Format native calendar text within the specified byte capacity (including the terminator).
    pub fn format(&self, pattern: &[u8], capacity: usize) -> io::Result<Vec<u8>> {
        let Some(local) = &self.local else {
            return Err(io::Error::other("localtime error"));
        };
        let pattern = CString::new(pattern.split(|&ch| ch == 0).next().unwrap_or_default())
            .map_err(io::Error::other)?;
        let mut output = Vec::new();
        output
            .try_reserve_exact(capacity)
            .map_err(io::Error::other)?;
        output.resize(capacity, 0);
        #[expect(
            unsafe_code,
            reason = "Native strftime receives initialized tm and C format, bounded writable byte buffer"
        )]
        // SAFETY: output length is exactly the provided capacity and all inputs outlive the call.
        let count = unsafe {
            libc::strftime(
                output.as_mut_ptr().cast(),
                output.len(),
                pattern.as_ptr(),
                local,
            )
        };
        if count == 0 {
            return Err(io::Error::other("strftime returned zero"));
        }
        output.truncate(count);
        Ok(output)
    }
}
