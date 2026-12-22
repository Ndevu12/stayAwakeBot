//! The fix's own copy of its base: the base's files in a folder of saw's, the branch set to the base, and each commit landed on that branch.

use std::fs;
use std::path::{Path, PathBuf};

use saw_engine::planner::PlannedTarget;
use saw_git::Git;
use saw_git::history::GitRepo;
use saw_git::history::deliveries::commit_named;
use saw_git::working_tree::listed_entries::{blob, git_dir, tree_entries};
use saw_git::governed::signing::commit_signing;
use saw_git::governed::written::windows_can_hold;
use saw_git::working_tree::saved_branch::{PrivateIndex, commit_tree, create_branch, move_branch, signed_commit_tree, store_blob};
use saw_platform::sandbox::scratch::Scratch;

use crate::remediation::changes::ROLLBACK_DIR;

/// The name and email the fix commits carry.
pub const FIX_AUTHOR: (&str, &str) = ("StayAwakeBot Security", "security-bot@stayawake.local");
const SUBMODULE: &str = "160000";
const LINK: &str = "120000";
const NO_OBJECT: &str = "0000000000000000000000000000000000000000";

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
        let files = || entries.iter().filter_map(|(path, listed)| Some((path.with_surrogates_replaced(), listed.first().filter(|(mode, _)| mode != SUBMODULE)?)));
        for (path, _) in files() {
            if !stays_in_a_checkout(&path) {
                return None;
            }
            fs::create_dir_all(dir.join(path).parent()?).ok()?;
        }
        for (path, (mode, oid)) in files() {
            write_entry(&dir.join(path), &blob(git, repo, oid)?, mode).ok()?;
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

    /// Commit the folder onto the branch, telling whether the commit landed.
    pub fn commit(&mut self, message: &str) -> bool {
        let index = PrivateIndex::new(self.git, &self.repo, &self.index_file);
        let Some(before) = tree_entries(self.git, &self.repo, &self.tip) else { return false };
        if !index.read_tree(&self.tip) {
            return false;
        }
        let mut lines: Vec<Vec<u8>> = Vec::new();
        for path in before.keys() {
            let name = path.with_surrogates_replaced();
            if fs::symlink_metadata(self.dir.join(&name)).is_err() && before[path].first().is_some_and(|(mode, _)| mode != SUBMODULE) {
                lines.push(format!("0 {NO_OBJECT}\t{name}").into_bytes());
            }
        }
        let mut files = Vec::new();
        walk(&self.dir, &self.dir, &mut files);
        for (name, mode, bytes) in files {
            let Some(object) = store_blob(self.git, &self.repo, bytes) else { return false };
            lines.push(format!("{mode} {object}\t{name}").into_bytes());
        }
        let mut feed = lines.join(&0u8);
        feed.push(0);
        if !index.set_entries(feed) {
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

/// Tell whether a stored path stays below a checkout and outside its git folder, under a name the system can hold.
fn stays_in_a_checkout(path: &str) -> bool {
    let holds = |part: &str| !matches!(part.to_lowercase().as_str(), "" | "." | ".." | ".git" | "git~1");
    path.split('/').all(holds) && (!cfg!(windows) || windows_can_hold(path.as_bytes()))
}

/// Write one stored entry in its place, refusing a file whose name a link holds.
#[cfg(unix)]
fn write_entry(at: &Path, bytes: &[u8], mode: &str) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if mode == LINK {
        return std::os::unix::fs::symlink(String::from_utf8_lossy(bytes).as_ref(), at);
    }
    if at.is_symlink() {
        return Err(std::io::ErrorKind::AlreadyExists.into());
    }
    fs::write(at, bytes)?;
    if mode == "100755" {
        fs::set_permissions(at, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn write_entry(at: &Path, bytes: &[u8], _mode: &str) -> std::io::Result<()> {
    fs::write(at, bytes)
}

/// List each file under a folder with its index mode and bytes, the rollback copies left out.
fn walk(top: &Path, folder: &Path, found: &mut Vec<(String, &'static str, Vec<u8>)>) {
    let Ok(listed) = fs::read_dir(folder) else { return };
    for item in listed.flatten() {
        let path = item.path();
        let Ok(name) = path.strip_prefix(top).map(|rel| rel.to_string_lossy().replace('\\', "/")) else { continue };
        if name == ".git" || name == ROLLBACK_DIR || name.starts_with(&format!("{ROLLBACK_DIR}/")) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&path).map(|to| to.to_string_lossy().into_owned()).unwrap_or_default();
            found.push((name, LINK, target.into_bytes()));
        } else if meta.is_dir() {
            walk(top, &path, found);
        } else if let Ok(bytes) = fs::read(&path) {
            found.push((name, if executable(&meta) { "100755" } else { "100644" }, bytes));
        }
    }
}

#[cfg(unix)]
fn executable(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o100 != 0
}

#[cfg(not(unix))]
fn executable(_meta: &fs::Metadata) -> bool {
    false
}
