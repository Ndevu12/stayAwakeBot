//! Puts saw's hooks in place for `saw hook install`, back for `saw hook repair` and takes them away
//! for `saw hook uninstall`, writing what main writes, in the order main writes it.

mod git_settings;
mod keep_current;
mod outcome;
mod put_back;
mod record;
mod repair;
mod repairing;
mod repositories;
mod set_aside;
mod settle;
mod settling;
mod uninstall;

use std::fs;
use std::path::{Path, PathBuf};

use saw_engine::records::Records;
use saw_platform::programs::on_path::{program_on_path, runnable_file};
use saw_platform::sandbox::paths::real_path;
use saw_platform::sandbox::stores::Stores;

use crate::hook_posture::HookAccount;

pub use keep_current::keep_current;
pub use outcome::{lines, Action, DIM, OK, UNVERIFIED, WARN};
pub use repairing::{repair_hooks, Repairing, NOTHING_TO_REPAIR};
pub use repositories::{repositories_named_by, Named};
pub use settling::{settle_hooks, Settling};
pub use uninstall::{uninstall, Removal, NOT_ALL_REMOVED};

/// The account saw's hooks are installed on, with the `saw` they run and the config they scan with.
pub struct Installing<'a> {
    pub account: &'a HookAccount<'a>,
    pub saw: String,
    pub config: Option<String>,
}

impl Installing<'_> {
    /// Name saw's record folder.
    fn records_folder(&self) -> PathBuf {
        Stores::new(self.account.environment).records_folder()
    }

    /// Name the hook scan cache, the list of repositories saw's hooks are kept current in.
    fn scan_cache(&self) -> PathBuf {
        Stores::new(self.account.environment).hook_scan_cache()
    }
}

/// Find a `saw` that runs: the one on the PATH, else this program.
pub fn saw_executable(account: &HookAccount<'_>) -> Option<String> {
    let this_program = std::env::current_exe().ok().map(|program| real_path(&program));
    [program_on_path("saw", account.environment), this_program].into_iter().flatten().find(|program| runnable_file(program)).map(|program| program.display().to_string())
}

/// Read saw's records through the account's git.
fn records<'a>(folder: &'a Path, account: &'a HookAccount<'a>) -> Records<'a> {
    Records::new(folder, account.git)
}

/// Tell whether a path is a link.
fn is_link(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_symlink())
}

/// Tell whether anything is at a path, a link that leads nowhere included.
fn lexists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// List a folder's entries, sorted.
fn sorted_entries(folder: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut entries = fs::read_dir(folder)?.map(|entry| entry.map(|entry| entry.path())).collect::<std::io::Result<Vec<_>>>()?;
    entries.sort();
    Ok(entries)
}
