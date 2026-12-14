//! Runs the autorun audit on this host: the real surface enumeration, provenance attribution and
//! content judges handed to the audit probe.

use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_git::hook_scripts::honours_exec_bit;
use saw_git::Git;
use saw_platform::env::Environment;
use saw_platform::files::LocalDisk;
use saw_platform::programs::plist::plist_as_xml;
use saw_platform::programs::SystemAsker;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::baseline::BaselineStore;
use super::entry::{AutorunEntry, DirectoryListing};
use super::grade::{ContentJudges, SawHookScripts};
use super::provenance::{attribute, Attribution, Machine, PathClass, SawsOwn};
use super::surface::{enumerate_entries, user_persistence_dirs, SurfacePlaces};
use super::windows::{self, command_shapes, SystemRegistry, WindowsReaders};
use super::{check_autorun, AutorunSources};
use crate::host::agents::grading::pattern_stopped;
use crate::host::models::HygieneIssue;
use crate::host::outcome::CheckStopped;

const PROVENANCE_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const WMI_PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// What the audit is given that saw's own install records answer: the hooks folders git runs, what
/// saw placed on this machine, and saw's own hook scripts.
pub struct SawsRecords<'a> {
    pub git_hook_dirs: &'a dyn Fn(&mut Vec<SurrogateText>) -> Vec<PathBuf>,
    pub saws_own: &'a dyn SawsOwn,
    pub saw_hooks: &'a dyn SawHookScripts,
}

/// Turn a binary plist into XML with the system `plutil`, on macOS only. Takes the path. Returns
/// the XML, or None elsewhere or when `plutil` cannot read it.
fn binary_plist_as_xml(path: &Path) -> Option<String> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    plist_as_xml(path).ok()
}

/// Run the autorun audit on this host. Takes the environment, the git handle and saw's own records.
/// Returns the findings, or what stopped the check.
pub fn check_autorun_on_this_host(env: &Environment, git: &Git, records: &SawsRecords<'_>) -> Result<Vec<HygieneIssue>, CheckStopped> {
    let disk = LocalDisk::new(env.home());
    let programs = SystemAsker { timeout: PROVENANCE_PROBE_TIMEOUT };
    let wmi_programs = SystemAsker { timeout: WMI_PROBE_TIMEOUT };
    let registry = SystemRegistry;
    let windows_readers = WindowsReaders { registry: &registry, env, programs: &wmi_programs };
    let read_windows = |unread: &mut Vec<SurrogateText>| windows::entries(unread, &windows_readers);
    let exec_bit = |hooks: &Path| honours_exec_bit(git, hooks);
        let places = SurfacePlaces {
        persistence_dirs: user_persistence_dirs(&env.home()),
        git_hook_dirs: records.git_hook_dirs,
        hooks_honour_exec_bit: &exec_bit,
        binary_plist: &binary_plist_as_xml,
        windows_entries: windows::applies().then_some(&read_windows as &dyn Fn(&mut Vec<SurrogateText>) -> Vec<AutorunEntry>),
    };
    let mut found_listing = DirectoryListing::new();
    let (entries, unread) = enumerate_entries(&places, &mut found_listing).map_err(pattern_stopped)?;
    let enumerate = move |listing: &mut DirectoryListing| {
        listing.extend(found_listing.clone());
        (entries.clone(), unread.clone())
    };
    let machine = Machine { env, disk: &disk, programs: &programs, saws_own: records.saws_own };
    let unknown = || Attribution { exec_class: PathClass::Unknown, owner: None, signed: None };
    let attribute_entry = |entry: &AutorunEntry| attribute(&entry.provenance_view(), &machine).unwrap_or_else(|_| unknown());
    let shapes = |entry: &AutorunEntry| command_shapes(entry, env, &disk);
    let judges = ContentJudges { saw_hooks: records.saw_hooks, windows_shapes: &shapes, disk: &disk };
    let sources = AutorunSources { enumerate: &enumerate, attribute: &attribute_entry };
    check_autorun(&sources, &judges, &BaselineStore::for_environment(env)).map_err(pattern_stopped)
}
