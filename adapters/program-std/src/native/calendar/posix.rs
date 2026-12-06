use super::super::widen_time_component;
use super::WallTime;
use std::{io, mem::MaybeUninit};

pub(crate) fn wall_time() -> io::Result<WallTime> {
    let mut time = MaybeUninit::uninit();
    #[expect(
        unsafe_code,
        reason = "OS writes exactly one timeval to valid caller storage; timezone argument is unused"
    )]
    // SAFETY: output is aligned and writable; gettimeofday does not retain it.
    let status = unsafe { libc::gettimeofday(time.as_mut_ptr(), std::ptr::null_mut()) };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    #[expect(
        unsafe_code,
        reason = "gettimeofday success initialized the exact timeval output"
    )]
    // SAFETY: the preceding successful call filled the output.
    let time = unsafe { time.assume_init() };
    Ok(WallTime {
        seconds: widen_time_component(time.tv_sec),
        micros: widen_time_component(time.tv_usec),
    })
}
