//! Reads how much memory the system can still give without swapping.

/// Give the bytes of memory the system can still give, None when they cannot be read.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn available_bytes() -> Option<u64> {
    available_bytes_in(&std::fs::read_to_string("/proc/meminfo").ok()?)
}

/// Give the bytes of memory the system can still give: unknown where the system does not say.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn available_bytes() -> Option<u64> {
    None
}

/// Read the memory available from the text of /proc/meminfo, in bytes.
pub fn available_bytes_in(meminfo: &str) -> Option<u64> {
    let line = meminfo.lines().find_map(|line| line.strip_prefix("MemAvailable:"))?;
    let mut words = line.split_ascii_whitespace();
    let kibibytes: u64 = words.next()?.parse().ok()?;
    (words.next() == Some("kB") && words.next().is_none()).then_some(())?;
    Some(kibibytes.saturating_mul(1024))
}
