//! Reports what the packages `npm install -g` wrote carry. Their tree sits outside every repository
//! and, on most installs, outside the home folder. A repository scan never reads it, and wiping the
//! home folder does not remove it.

#[cfg(unix)]
mod global_tree;
mod roots;

use std::path::{Path, PathBuf};

use saw_detect::matchers::Matcher;
use saw_detect::signatures::Signatures;
use saw_engine::examiner::folder::Folder;
use saw_engine::examiner::local::LocalTarget;
use saw_engine::policy::ScanOptions;
use saw_platform::files::path_text;
use saw_utils::encodings::surrogate_text::SurrogateTextBuilder;

use super::host_artifacts::HostFacts;
use super::models::{HygieneIssue, WIPER_NOTE};
use super::outcome::{CheckOutcome, CheckStopped, run_probe};

#[cfg(unix)]
pub use global_tree::{GlobalNpmInstalledTree, global_tree_audit};
pub use roots::global_module_roots;

/// The id of a finding in a globally installed package.
pub const GLOBAL_INSTALL_FINDING_ID: &str = "global-install-tree";

/// The label `saw audit` shows for this check.
pub const LABEL: &str = "global install tree";

/// The audit whose findings this check reports.
const AUDIT: &str = "installed-package-audit";

/// What this check asks of the rest of saw.
pub struct GlobalTreeParts<'a> {
    /// The package audit, as `global_tree_audit` builds it.
    pub audit: &'a dyn Matcher,
    /// The signatures saw ships.
    pub signatures: &'a Signatures,
    /// Whether a location is held by a saw control.
    pub held_by_us: &'a dyn Fn(&Path) -> bool,
}

/// Report what the globally installed packages carry. Nothing is reported for a location a saw
/// control holds, and nothing for being absent from a lockfile. Takes the host's facts and the
/// parts it asks. Returns a finding for each the package audit reports, or what stopped the check.
pub fn check_global_install_tree(host: &HostFacts, parts: &GlobalTreeParts<'_>) -> Result<Vec<HygieneIssue>, CheckStopped> {
    let roots = global_module_roots(host, parts.held_by_us).map_err(|error| stopped(&error))?;
    if cfg!(not(unix)) && !roots.is_empty() {
        return Err(stopped(&"the installed package audit does not run on this system yet"));
    }
    let served = parts.signatures.for_matcher(AUDIT);
    let mut issues = Vec::new();
    for root in roots {
        let target = target_for(&root, &host.home);
        let found = parts.audit.scan(&target, served).map_err(|error| stopped(&error))?;
        issues.extend(found.iter().map(|found| issue(&found.finding.description, &root)));
    }
    Ok(issues)
}

/// Run this check as one of the audit's checks. Takes the host's facts and the parts it asks.
/// Returns its outcome.
pub fn global_install_tree_outcome(host: &HostFacts, parts: &GlobalTreeParts<'_>) -> CheckOutcome {
    run_probe(LABEL, || check_global_install_tree(host, parts), None, false)
}

/// Aim the package audit's own reader at the prefix holding a package folder, read in full. Takes
/// the folder and the home folder. Returns the target.
fn target_for(root: &Path, home: &Path) -> LocalTarget<'static> {
    let options = ScanOptions {
        exclude_dirs: Default::default(),
        keep_dirs: Default::default(),
        max_file_bytes: 2_000_000,
        remote_clone_depth: 50,
        scan_build_outputs: false,
        deep: false,
        history: false,
        dependency_advisories: true,
        external_audit: false,
    };
    let prefix = root.parent().map_or_else(PathBuf::new, Path::to_path_buf);
    let folder = Folder::new(prefix, root.display().to_string(), None, &options);
    LocalTarget::new(folder, &options, home.to_path_buf(), None)
}

/// Build the finding for one package the audit reported. Takes the audit's description and the
/// package folder. Returns the finding.
fn issue(description: &str, root: &Path) -> HygieneIssue {
    let mut detail = SurrogateTextBuilder::default();
    detail.push_str(description);
    detail.push_str(" It is installed for every project on this host, under ");
    detail.push_view(path_text(root).view());
    detail.push_str(".");
    HygieneIssue::new(
        GLOBAL_INSTALL_FINDING_ID,
        "warning",
        "A globally installed package was reported",
        detail.finish(),
        format!("Remove or reinstall it from a source you trust, and rotate credentials LAST — {WIPER_NOTE}."),
    )
}

/// Name what stopped the check. Takes the error. Returns the check's stop.
fn stopped(error: &dyn std::fmt::Display) -> CheckStopped {
    CheckStopped { kind: "Error".to_string(), message: error.to_string() }
}
