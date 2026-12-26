//! The fix's own copy of its base: the base's files in folders of saw's, the branch set to the base, and each commit landed on that branch.

use std::fs;
use std::path::{Path, PathBuf};

use saw_engine::planner::{HeldApart, PlannedTarget};
use saw_git::Git;
use saw_git::history::GitRepo;
use saw_git::history::deliveries::commit_named;
use saw_git::working_tree::listed_entries::{Entries, git_dir, tree_entries};
use saw_git::governed::signing::commit_signing;
use saw_git::working_tree::saved_branch::{PrivateIndex, commit_tree, create_branch, move_branch, ref_named_in_full, signed_commit_tree};
use saw_git::working_tree::ignored_file::is_ignored;
use saw_platform::files::path_of_text;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::changed_files::{changed_entries, entry_of, files_held_apart};
use super::checkout_files::{LINK, SUBMODULE, folders_of_stored_files, stored_files, stored_name, takes_the_place_of_another};
use super::fix_folders::FixFolders;

/// The name and email the fix commits carry.
pub const FIX_AUTHOR: (&str, &str) = ("StayAwakeBot Security", "security-bot@stayawake.local");
const IGNORE_FILE: &str = ".gitignore";

/// The base's files in folders of saw's, and the branch each fix commit lands on.
pub struct FixCheckout<'a> {
    git: &'a Git,
    repo: PathBuf,
    folders: FixFolders,
    stored: Entries,
    pub branch: String,
    tip: String,
    index_file: PathBuf,
    pub signed: bool,
}

/// Tell whether a ref of exactly this full name names a commit in the repository.
pub fn ref_exists(git: &Git, repo: &Path, name: &str) -> bool {
    ref_named_in_full(git, repo, name) && !commit_named(&GitRepo::new(repo, git, None), name).is_empty()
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
    /// Write the base's files into new folders and set the branch to the base, or say why not.
    pub fn open(git: &'a Git, scratch: &Scratch, repo: &Path, branch: &str, baseref: &str) -> Option<FixCheckout<'a>> {
        FixCheckout::open_holding(git, scratch, repo, branch, baseref, None)
    }

    /// Open a copy to change a few files in, its folders holding only those files, the base's links and its ignore files.
    pub fn open_for_files(git: &'a Git, scratch: &Scratch, repo: &Path, branch: &str, baseref: &str, files: &[&SurrogateText]) -> Option<FixCheckout<'a>> {
        let held = |path: &SurrogateText, mode: Option<&str>| files.contains(&path) || path.view().ends_with(IGNORE_FILE) || mode == Some(LINK);
        let picked = |entries: &Entries| entries.iter().filter(|(path, listed)| held(path, listed.first().map(|(mode, _)| mode.as_str()))).map(|(path, listed)| (path.clone(), listed.clone())).collect();
        FixCheckout::open_holding(git, scratch, repo, branch, baseref, Some(&picked))
    }

    /// Write the base's files, or its folders and the files `wanted` picks from its entries, and set the branch to the base.
    fn open_holding(git: &'a Git, scratch: &Scratch, repo: &Path, branch: &str, baseref: &str, wanted: Option<&dyn Fn(&Entries) -> Entries>) -> Option<FixCheckout<'a>> {
        if branch_checked_out(git, repo, branch) != Some(false) {
            return None;
        }
        let base = commit_named(&GitRepo::new(repo, git, None), baseref);
        let entries = tree_entries(git, repo, &base)?;
        let picked = wanted.map(|pick| pick(&entries));
        let links = stored_files(picked.as_ref().unwrap_or(&entries)).filter(|(_, mode, _)| *mode == LINK).map(|(link, ..)| link);
        let folders = folders_of_stored_files(git, scratch, repo, &entries, picked.as_ref())?.with_links_led(git, repo, links)?;
        let index_file = scratch.new_dir("the fix index", None).ok()?.join("index");
        create_branch(git, repo, branch, &base).then_some(FixCheckout { git, repo: repo.to_path_buf(), folders, stored: entries, branch: branch.to_string(), tip: base, index_file, signed: true })
    }

    /// The copy planned as its repository on the fix branch, its history, settings and kept copies read from the repository.
    pub fn planned(&self) -> PlannedTarget {
        PlannedTarget::fix_copy(self.folders.first().dir.clone(), self.repo.clone(), self.fix_branch()).with_files_held_apart(self.files_held_apart())
    }

    /// Plan the copy to stand for the pushed fix branch, judged by the copy's own git settings and hooks.
    pub fn planned_as_pushed(&self) -> PlannedTarget {
        PlannedTarget::branch_copy(self.folders.first().dir.clone(), self.repo.clone(), self.fix_branch()).with_files_held_apart(self.files_held_apart())
    }

    fn files_held_apart(&self) -> Vec<HeldApart> {
        files_held_apart(self.git, &self.repo, &self.folders, &self.stored)
    }

    /// The folders the base's files are in.
    pub fn folders(&self) -> &FixFolders {
        &self.folders
    }

    /// The entries the base stores.
    pub fn stored(&self) -> &Entries {
        &self.stored
    }

    fn fix_branch(&self) -> String {
        format!("refs/heads/{}", self.branch)
    }

    /// The commit the fix branch points at.
    pub fn tip(&self) -> &str {
        &self.tip
    }

    /// List the submodules of the branch's tip by their path.
    pub fn submodules(&self) -> Vec<PathBuf> {
        let entries = tree_entries(self.git, &self.repo, &self.tip).unwrap_or_default();
        entries.iter().filter(|(_, listed)| listed.iter().any(|(mode, _)| mode == SUBMODULE)).filter_map(|(path, _)| path_of_text(path)).collect()
    }

    /// Tell whether a file at this path would take the place of something else the base stores.
    pub fn takes_the_place_of_another(&self, path: &SurrogateText) -> bool {
        takes_the_place_of_another(&self.stored, path)
    }

    /// Commit what changed in the folders onto the branch, telling whether a commit landed: none does when nothing changed.
    pub fn commit(&mut self, message: &str) -> bool {
        let Some(stored) = tree_entries(self.git, &self.repo, &self.tip) else { return false };
        let Some(changed) = changed_entries(self.git, &self.repo, &self.folders, &stored) else { return false };
        self.land(&changed, message)
    }

    /// Commit the named files of the folders onto the branch, every other file kept from the base.
    /// Tells whether a commit landed: none does when a file equals the base's or is one its ignore files leave out.
    pub fn commit_files(&mut self, files: &[PathBuf], message: &str) -> bool {
        let Some(changed) = files.iter().map(|file| self.entry_for(file)).collect::<Option<Vec<_>>>() else { return false };
        self.land(&changed, message)
    }

    /// The index entry that sets a file of the folders, None when it changes nothing or is ignored.
    fn entry_for(&self, file: &Path) -> Option<Vec<u8>> {
        let folder = self.folders.holding(&stored_name(Path::new(""), file)?);
        let dir = &folder.dir;
        let root = fs::canonicalize(dir).ok()?;
        let within = fs::canonicalize(root.join(file)).ok()?;
        let name = stored_name(&root, &within)?;
        let stored = tree_entries(self.git, &self.repo, &self.tip)?;
        let held = stored.get(&name).and_then(|listed| listed.first());
        if held.is_none() && is_ignored(self.git, dir, within.strip_prefix(&root).ok()?)? {
            return None;
        }
        entry_of(self.git, &self.repo, folder, &within, &name, held)
    }

    /// Commit the tip's tree with the index entries set in it, telling whether a commit landed: none does for no entry.
    fn land(&mut self, changed: &[Vec<u8>], message: &str) -> bool {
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

    /// Delete the folders, leaving the branch.
    pub fn remove(&self) {
        self.folders.remove();
    }
}
