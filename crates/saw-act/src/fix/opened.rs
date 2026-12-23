//! The first step of a fix: its base resolved, its branch chosen and its copy of the base opened, ready for the engine to scan.

use std::path::{Path, PathBuf};

use saw_engine::planner::PlannedTarget;
use saw_git::history::GitRepo;
use saw_git::history::deliveries::{commit_named, is_ancestor};
use saw_git::naming::SIBLING_LIMIT;
use saw_git::origin::default_branch;
use saw_model::scan_report::ScanResult;

use super::branches::choose_fix_branch;
use super::build::FixParts;
use super::build_parts::Stopped;
use super::engine_reads::FolderScan;
use super::fix_checkout::{FixCheckout, ref_exists};
use super::verdict::BaseState;

/// A fix whose copy is open: the repository, its base and the ref the base is read from.
pub struct OpenedFix<'a> {
    pub repo: PathBuf,
    pub base: String,
    pub baseref: String,
    pub checkout: FixCheckout<'a>,
}

impl OpenedFix<'_> {
    /// The folder the engine scans for this fix.
    pub fn copy(&self) -> &Path {
        &self.checkout.dir
    }

    /// The copy planned at the fix branch of its repository.
    pub fn planned(&self) -> PlannedTarget {
        self.checkout.planned()
    }
}

/// Open the fix for one repository on a base, the default when none is named, or say why none can be built.
pub fn open_fix<'a>(parts: &FixParts<'a>, repo: &Path, base: Option<&str>) -> Result<OpenedFix<'a>, Stopped> {
    let git = parts.git;
    let base = base.map_or_else(|| default_branch(git, repo), str::to_string);
    let on_origin = |name: &str| format!("refs/remotes/origin/{name}");
    let baseref = if ref_exists(git, repo, &on_origin(&base)) { on_origin(&base) } else { format!("refs/heads/{base}") };
    if !ref_exists(git, repo, &baseref) {
        return Err(Stopped::new(BaseState::Aborted, "no default branch to build a fix from — skipped", &base));
    }
    let objects = GitRepo::new(repo, git, None);
    let forward = |name: &str| is_ancestor(&objects, &commit_named(&objects, &on_origin(name)), &commit_named(&objects, &baseref)) == Some(true);
    let branch = choose_fix_branch(&base, &mut |name| ref_exists(git, repo, &on_origin(name)), &mut |name| forward(name), SIBLING_LIMIT);
    let Some(checkout) = FixCheckout::open(git, parts.scratch, repo, &branch, &baseref) else {
        return Err(Stopped::new(BaseState::Aborted, "could not create worktree", &base));
    };
    Ok(OpenedFix { repo: repo.to_path_buf(), base, baseref, checkout })
}

impl From<ScanResult> for FolderScan {
    fn from(result: ScanResult) -> FolderScan {
        FolderScan { findings: result.findings, advisories: result.advisories, error: result.error, merges_left_unchecked: result.merges_left_unchecked.unwrap_or_default(), left_out: result.left_out }
    }
}
