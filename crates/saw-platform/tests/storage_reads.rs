//! Tests that saw reads the memory free and tells a file system kept in memory from one on disk.

use saw_platform::memory::available_bytes_in;

#[test]
fn the_memory_available_is_read_in_bytes() {
    let meminfo = "MemTotal:       16000000 kB\nMemFree:         2000000 kB\nMemAvailable:    7340032 kB\nBuffers:          100 kB\n";
    assert_eq!(available_bytes_in(meminfo), Some(7_340_032 * 1024));
}

#[test]
fn meminfo_without_a_readable_memory_available_gives_none() {
    assert_eq!(available_bytes_in("MemTotal:       16000000 kB\n"), None);
    assert_eq!(available_bytes_in("MemAvailable:    lots kB\n"), None);
    assert_eq!(available_bytes_in("MemAvailable:    7340032 MB\n"), None);
}

#[cfg(target_os = "linux")]
#[test]
fn shared_memory_is_memory_backed_and_proc_is_not() {
    use saw_platform::files::memory_backed::is_memory_backed;
    use std::path::Path;
    assert_eq!(is_memory_backed(Path::new("/proc")), Some(false));
    if Path::new("/dev/shm").is_dir() {
        assert_eq!(is_memory_backed(Path::new("/dev/shm")), Some(true));
    }
    assert_eq!(is_memory_backed(Path::new("/no/such/folder")), None);
    assert!(saw_platform::memory::available_bytes().is_some_and(|bytes| bytes > 0));
}
