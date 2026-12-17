//! Fills a buffer with random bytes from the system's own generator.

use std::io;

/// Fill a buffer with random bytes from the system.
#[cfg(unix)]
pub fn fill_random(buffer: &mut [u8]) -> io::Result<()> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")?.read_exact(buffer)
}

/// Fill a buffer with random bytes from the system.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn fill_random(buffer: &mut [u8]) -> io::Result<()> {
    use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
    let size = u32::try_from(buffer.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: the buffer is valid for `size` bytes, and the system's own generator needs no handle.
    let status = unsafe { BCryptGenRandom(std::ptr::null_mut(), buffer.as_mut_ptr(), size, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status < 0 {
        return Err(io::Error::other(format!("the system gave no random bytes ({status:#x})")));
    }
    Ok(())
}
