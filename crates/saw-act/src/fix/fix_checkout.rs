//! The fix's own copy of its base: the base's files in a folder of saw's, the branch set to the base, and each commit landed on that branch.

use std::fs;
use std::path::{Path, PathBuf};

use saw_engine::planner::PlannedTarget;
use saw_git::Git;
use saw_git::history::GitRepo;
use saw_git::history::deliveries::commit_named;
use saw_git::working_tree::listed_entries::{blob, git_dir, tree_entries};
use saw_git::governed::signing::commit_signing;
use saw_git::working_tree::saved_branch::{PrivateIndex, commit_tree, create_branch, move_branch, signed_commit_tree};
use saw_platform::sandbox::scratch::Scratch;

use super::checkout_files::{SUBMODULE, changed_entries, place_in, stays_in_a_checkout, write_entry};

/// The name and email the fix commits carry.
pub const FIX_AUTHOR: (&str, &str) = ("StayAwakeBot Security", "security-bot@stayawake.local");

/// The base's files in a folder of saw's, and the branch each fix commit lands on.
pub struct FixCheckout<'a> {
    git: &'a Git,
    repo: PathBuf,
    pub dir: PathBuf,
    pub branch: String,
    tip: String,
    index_file: PathBuf,
    pub signed: bool,
}

/// Tell whether a ref names a commit in the repository.
pub fn ref_exists(git: &Git, repo: &Path, name: &str) -> bool {
    !commit_named(&GitRepo::new(repo, git, None), name).is_empty()
}

/// Name the origin's default branch, `main` when the origin names none.
pub fn default_branch(git: &Git, repo: &Path) -> String {
    let pointer = Path::new(&git_dir(git, repo)).join("refs/remotes/origin/HEAD");
    let named = fs::read_to_string(pointer).unwrap_or_default();
    let target = named.trim().strip_prefix("ref: ").unwrap_or_default();
    target.rsplit('/').next().filter(|name| !name.is_empty()).unwrap_or("main").to_string()
}

/// Tell whether a checkout of the repository, its own or a linked one, has the branch checked out, None when its git folder cannot be found.
pub fn branch_checked_out(git: &Git, repo: &Path, branch: &str) -> Option<bool> {
    let own = PathBuf::from(git_dir(git, repo));
    if own.as_os_str().is_empty() {
        return None;
    }
    let common = fs::read_to_string(own.join("commondir")).map_or_else(|_| own.clone(), |named| own.join(named.trim()));
    let wanted = format!("ref: refs/heads/{branch}");
    let names = |head: PathBuf| fs::read_to_string(head).is_ok_and(|text| text.trim() == wanted);
    if names(common.join("HEAD")) {
        return Some(true);
    }
    let linked = fs::read_dir(common.join("worktrees")).map(|listed| listed.flatten().map(|entry| entry.path()).collect::<Vec<_>>()).unwrap_or_default();
    Some(linked.into_iter().filter(|entry| entry.join("gitdir").exists()).any(|entry| names(entry.join("HEAD"))))
}

impl<'a> FixCheckout<'a> {
    /// Write the base's files into a new folder and set the branch to the base, or say why not.
    pub fn open(git: &'a Git, scratch: &Scratch, repo: &Path, branch: &str, baseref: &str) -> Option<FixCheckout<'a>> {
        if branch_checked_out(git, repo, branch) != Some(false) {
            return None;
        }
        let base = commit_named(&GitRepo::new(repo, git, None), baseref);
        let entries = tree_entries(git, repo, &base)?;
        let dir = scratch.new_dir("the fix worktree", None).ok()?;
        let files = || entries.iter().filter_map(|(path, listed)| Some((path, listed.first().filter(|(mode, _)| mode != SUBMODULE)?)));
        for (path, _) in files() {
            if !stays_in_a_checkout(path) {
                return None;
            }
            fs::create_dir_all(place_in(&dir, path)?.parent()?).ok()?;
        }
        for (path, (mode, oid)) in files() {
            write_entry(&place_in(&dir, path)?, &blob(git, repo, oid)?, mode).ok()?;
        }
        let index_file = scratch.new_dir("the fix index", None).ok()?.join("index");
        create_branch(git, repo, branch, &base).then_some(FixCheckout { git, repo: repo.to_path_buf(), dir, branch: branch.to_string(), tip: base, index_file, signed: true })
    }

    /// The copy planned as its repository on the fix branch, its history, settings and kept copies read from the repository.
    pub fn planned(&self) -> PlannedTarget {
        PlannedTarget::fix_copy(self.dir.clone(), self.repo.clone(), self.fix_branch())
    }

    /// Plan the copy to stand for the pushed fix branch, judged by the copy's own git settings and hooks.
    pub fn planned_as_pushed(&self) -> PlannedTarget {
        PlannedTarget::branch_copy(self.dir.clone(), self.repo.clone(), self.fix_branch())
    }

    fn fix_branch(&self) -> String {
        format!("refs/heads/{}", self.branch)
    }

    /// The commit the fix branch points at.
    pub fn tip(&self) -> &str {
        &self.tip
    }

    /// Commit what changed in the folder onto the branch, telling whether a commit landed: none does when nothing changed.
    pub fn commit(&mut self, message: &str) -> bool {
        let Some(stored) = tree_entries(self.git, &self.repo, &self.tip) else { return false };
        let Some(changed) = changed_entries(self.git, &self.repo, &self.dir, &stored) else { return false };
        let index = PrivateIndex::new(self.git, &self.repo, &self.index_file);
        let mut feed = changed.join(&0u8);
        feed.push(0);
        if changed.is_empty() || !index.read_tree(&self.tip) || !index.set_entries(feed) {
            return false;
        }
        let Some(tree) = index.write_tree() else { return false };
        let Some(commit) = self.signed_where_asked(&tree, message) else { return false };
        if branch_checked_out(self.git, &self.repo, &self.branch) != Some(false) {
            return false;
        }
        if !move_branch(self.git, &self.repo, &self.branch, &commit, &self.tip) {
            return false;
        }
        self.tip = commit;
        true
    }

    /// Commit a tree on the tip, signed where the repository asks, noting an unsigned fallback.
    fn signed_where_asked(&mut self, tree: &str, message: &str) -> Option<String> {
        let signing = commit_signing(self.git, &self.repo);
        if signing.iter().any(|setting| setting == "commit.gpgsign=true") {
            let message_file = self.index_file.with_file_name("message");
            let line_ended = if message.ends_with('\n') { message.to_string() } else { format!("{message}\n") };
            let signed = fs::write(&message_file, line_ended).ok().and_then(|_| signed_commit_tree(self.git, &self.repo, tree, &self.tip, &message_file, FIX_AUTHOR, &signing).ok());
            let _ = fs::remove_file(&message_file);
            if let Some(commit) = signed {
                return Some(commit);
            }
            self.signed = false;
        }
        commit_tree(self.git, &self.repo, tree, &self.tip, message, FIX_AUTHOR).ok()
    }

    /// Delete the folder, leaving the branch.
    pub fn remove(&self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
