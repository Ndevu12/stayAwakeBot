//! Reads the room a folder's storage has, through a reader a test can stand in for.

use std::path::Path;

/// What saw reads about the storage under a folder before it writes much there.
pub trait StorageReads: Send + Sync {
    /// Give the bytes an unprivileged writer can still put on the file system holding a folder.
    fn available_bytes(&self, folder: &Path) -> Option<u64>;
    /// Tell whether the file system holding a folder keeps its files in memory.
    fn is_memory_backed(&self, folder: &Path) -> Option<bool>;
    /// Give the bytes of memory the system can still give.
    fn available_memory_bytes(&self) -> Option<u64>;
}

/// The storage the system reports.
pub struct SystemStorage;

impl StorageReads for SystemStorage {
    fn available_bytes(&self, folder: &Path) -> Option<u64> {
        super::free_space::available_bytes(folder)
    }

    fn is_memory_backed(&self, folder: &Path) -> Option<bool> {
        super::memory_backed::is_memory_backed(folder)
    }

    fn available_memory_bytes(&self) -> Option<u64> {
        crate::memory::available_bytes()
    }
}
