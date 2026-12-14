//! Reads the clock: the current moment, and the local offset from UTC at it.

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use saw_utils::local_time::Now;

/// Read the current moment and the local offset from UTC at it. Returns the moment, or why the
/// clock or the local time zone could not be read.
pub fn now() -> io::Result<Now> {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).map_err(io::Error::other)?;
    let utc_microseconds = i128::from(since.as_secs()) * 1_000_000 + i128::from(since.subsec_micros());
    Ok(Now { utc_microseconds, local_offset_seconds: local_offset(since.as_secs())? })
}

/// Read the local offset from UTC at a moment. Takes the moment as whole seconds from 1970-01-01
/// UTC. Returns the offset in seconds, or why the local time zone could not be read.
#[cfg(unix)]
#[allow(unsafe_code)]
fn local_offset(seconds: u64) -> io::Result<i64> {
    let moment = libc::time_t::try_from(seconds).map_err(io::Error::other)?;
    // SAFETY: an all-zero tm is a valid value of that plain struct.
    let mut parts: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are to locals that outlive the call.
    if unsafe { libc::localtime_r(&moment, &mut parts) }.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(i64::from(parts.tm_gmtoff))
}

/// Read the local offset from UTC at a moment. Takes the moment as whole seconds from 1970-01-01
/// UTC. Returns the offset in seconds, or why the local time zone could not be read.
#[cfg(windows)]
#[allow(unsafe_code)]
fn local_offset(seconds: u64) -> io::Result<i64> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::Storage::FileSystem::FileTimeToLocalFileTime;
    const TICKS_PER_SECOND: u64 = 10_000_000;
    const SECONDS_FROM_1601_TO_1970: u64 = 11_644_473_600;
    let ticks = (seconds + SECONDS_FROM_1601_TO_1970) * TICKS_PER_SECOND;
    let utc = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
    let mut local = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    // SAFETY: both pointers are to locals that outlive the call.
    if unsafe { FileTimeToLocalFileTime(&utc, &mut local) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let local_ticks = (u64::from(local.dwHighDateTime) << 32) | u64::from(local.dwLowDateTime);
    Ok((local_ticks as i64 - ticks as i64) / TICKS_PER_SECOND as i64)
}
