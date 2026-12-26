//! Finds the main checkout of a repository, and lists the files a checkout tracks.

use std::path::{Path, PathBuf};

use saw_platform::files::{Tracked, path_of_text};
use saw_platform::programs::Finished;
use saw_utils::encodings::surrogate_escape::decoded;

use super::listed_entries::{git_dir, index_entries};
use crate::calls::WORKTREE_LIST;
use crate::history::reads::GITLINK_MODE;
use crate::{Git, Request};

/// The file in the git folder of a linked worktree that names the folder it shares.
const SHARED_FOLDER: &str = "commondir";
const FOLDER_LINE: &[u8] = b"worktree ";
const BARE_LINE: &[u8] = b"bare";

/// Give the folder of a repository's main checkout from any of its checkouts, None for a bare repository or when git did not say.
pub fn main_checkout(git: &Git, repo: &Path) -> Option<PathBuf> {
    let own = git_dir(git, repo);
    if own.is_empty() {
        return None;
    }
    if !Path::new(&own).join(SHARED_FOLDER).exists() {
        return Some(repo.to_path_buf());
    }
    let listed = git.run(&Request::new(Some(repo), WORKTREE_LIST.call())).ok().filter(Finished::succeeded)?.stdout;
    let mut first = listed.split(|byte| *byte == b'\n').take_while(|line| !line.is_empty());
    let folder = path_of_text(&decoded(first.next()?.strip_prefix(FOLDER_LINE)?))?;
    (!first.any(|line| line == BARE_LINE)).then_some(folder)
}

/// List the files and links a repository's checkout tracks, None when git failed.
pub fn tracked_files(git: &Git, repo: &Path) -> Option<Tracked> {
    let is_a_file = |listed: &[(String, String)]| listed.iter().all(|(mode, _)| mode != GITLINK_MODE);
    Some(index_entries(git, repo)?.iter().filter(|(_, listed)| is_a_file(listed)).filter_map(|(name, _)| path_of_text(name)).collect())
}
