//! Hears what a scan run tells while it works, each call on the thread that runs the scan.

use std::path::Path;

use saw_utils::encodings::surrogate_text::SurrogateText;

use super::run::TargetScan;

/// The work a target holds: its files, their size in bytes, the commits its references reach, and
/// the workers that read it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TargetWork {
    pub files: u64,
    pub bytes: u64,
    pub commits: u64,
    pub workers: u64,
}

/// Hears a scan run's moments. Each method a reporter leaves out does nothing.
pub trait ScanProgress {
    /// Tell whether the reporter shows the work a sole target holds, which costs a walk and a git
    /// count to measure.
    fn shows_work(&self) -> bool {
        false
    }

    /// Hear that the scan of a sole target begins, from its folder.
    fn sole_target_started(&mut self, _root: &Path) {}

    /// Hear the work a sole target holds, from the name it is shown by and its work.
    fn sole_target_work(&mut self, _shown: &SurrogateText, _work: &TargetWork) {}

    /// Hear that a scan of several targets begins, from how many there are.
    fn targets_started(&mut self, _count: usize) {}

    /// Hear that one of several targets began, from its place in the list and its shown name.
    fn target_started(&mut self, _index: usize, _shown: &SurrogateText) {}

    /// Hear that one of several targets finished in time, from its place in the list and its scan.
    fn target_finished(&mut self, _index: usize, _scan: &TargetScan) {}
}

/// Hears nothing.
pub struct Unheard;

impl ScanProgress for Unheard {}
