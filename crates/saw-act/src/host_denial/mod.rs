//! Places one host denial, or takes it back, and reads each act back: the denial pass of
//! `saw harden`.

mod placing;
mod sealing;
mod taking_back;

use std::path::{Path, PathBuf};

use saw_platform::host_denial::HostRights;
use saw_utils::local_time::Now;

use crate::remove_kit::StagingKitTest;

pub use placing::apply_one;
pub use taking_back::remove_one;

/// What the denial pass needs: the host's rights, the known kits, the time, and saw's own records.
pub struct DenialActs<'a> {
    pub rights: &'a HostRights<'a>,
    pub kits: &'a dyn StagingKitTest,
    pub now: &'a Now,
    /// The folder a removed kit's facts are recorded in.
    pub capture_dir: PathBuf,
    /// The record of what saw moved aside.
    pub hold_record: PathBuf,
}

impl DenialActs<'_> {
    fn privileged(&self) -> bool {
        self.rights.privileged
    }

    /// Tell whether a folder holds a known kit, false for anything that cannot be told.
    fn is_the_kit(&self, path: &Path) -> bool {
        matches!(self.kits.holds_a_kit(path), Ok(true))
    }
}
