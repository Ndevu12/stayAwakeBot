//! The finite set of places on this host that re-run code by themselves, read as autorun entries:
//! launch agents and systemd user units by file extension across the user-owned persistence
//! folders, the git hooks git runs through saw's template mechanism, and on Windows its own
//! start-up surfaces.

pub mod git_hooks;
pub mod launch_agent;
pub mod listing;
pub mod plist_lenient;
pub mod plist_strict;
pub mod systemd;

use std::path::{Path, PathBuf};

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::PatternError;

use self::launch_agent::{launch_agent_entry, BinaryPlistReader};
use self::listing::files_with_suffix;
use self::systemd::unit_entry;
use super::entry::{AutorunEntry, DirectoryListing};
use crate::host::os_service::ServiceFolders;

/// Reads the Windows surfaces, adding what it cannot read to the unread places.
pub type WindowsEntriesReader<'a> = &'a dyn Fn(&mut Vec<SurrogateText>) -> Vec<AutorunEntry>;

/// Where the enumeration looks and how it reads what it cannot read itself.
pub struct SurfacePlaces<'a> {
    /// The user-owned launch-agent and service folders.
    pub persistence_dirs: Vec<PathBuf>,
    /// Lists the git hooks folders, adding what git cannot answer for to the unread places.
    pub git_hook_dirs: &'a dyn Fn(&mut Vec<SurrogateText>) -> Vec<PathBuf>,
    /// Tells whether git keeps an executable bit in a hooks folder.
    pub hooks_honour_exec_bit: &'a dyn Fn(&Path) -> bool,
    /// Turns a binary plist into XML.
    pub binary_plist: BinaryPlistReader<'a>,
    /// Reads the Windows surfaces, adding what it cannot read to the unread places. None off
    /// Windows.
    pub windows_entries: Option<WindowsEntriesReader<'a>>,
}

/// Name the user-owned folders a user-level worm can plant a launch agent or service in without
/// root, from the persistence check's own list. Takes the home folder. Returns them.
pub fn user_persistence_dirs(home: &Path) -> Vec<PathBuf> {
    ServiceFolders::of_this_host(home).user_owned()
}

/// Enumerate every autorun entry on the persistence surface, in a stable order: launch agents, then
/// systemd units and timers, then git hooks, then the Windows surfaces. Takes the places and the
/// listing to fill with the names each persistence folder held. Returns the entries and the places
/// that exist but could not be read, or why a search stopped.
pub fn enumerate_entries(places: &SurfacePlaces<'_>, listing: &mut DirectoryListing) -> Result<(Vec<AutorunEntry>, Vec<SurrogateText>), PatternError> {
    let mut unread = Vec::new();
    let mut entries = Vec::new();
    for path in files_with_suffix(&places.persistence_dirs, &[".plist"], &mut unread, listing) {
        entries.extend(launch_agent_entry(&path, places.binary_plist));
    }
    for path in files_with_suffix(&places.persistence_dirs, &[".service", ".timer"], &mut unread, listing) {
        entries.extend(unit_entry(&path)?);
    }
    let hook_dirs = (places.git_hook_dirs)(&mut unread);
    entries.extend(git_hooks::git_hook_entries(&hook_dirs, places.hooks_honour_exec_bit, &mut unread)?);
    if let Some(windows_entries) = places.windows_entries {
        entries.extend(windows_entries(&mut unread));
    }
    Ok((entries, unread))
}
