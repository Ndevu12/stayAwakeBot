//! Puts the open folder back on a commit saw let in, keeping uncommitted work, with the branch
//! moved to it and HEAD left attached.

use std::path::{Path, PathBuf};

use saw_platform::sandbox::scratch::Scratch;
use saw_platform::sandbox::write::{self, AtALink, Mode};

use crate::calls::{REV_PARSE_COMMON_DIR, REV_PARSE_QUIETLY};
use crate::governed::apply::after_the_index::update_refs;
use crate::governed::{small_utf8_text, text_of};
use crate::repository_queries::RepositoryQueries;
use crate::working_tree::changes_in_the_way::changes_in_the_way;
use crate::working_tree::head_commit;
use crate::working_tree::prepared_move::PreparedMove;
use crate::working_tree::uncommitted::uncommitted_paths;
use crate::{Git, Request};

pub const PUT_BACK_LEFT_PART_WAY: &str = "the folder could not be put back, and it may have changed; check it with git status";
const NOT_PUT_BACK: &str = "the folder could not be put back";

/// Put the open folder back on a commit it holds, keeping uncommitted work, or give the sentence
/// saying why not, naming a folder that may have changed.
pub fn restore(git: &Git, scratch: &Scratch, repo: &Path, commit: &str) -> Result<(), &'static str> {
    let Some(git_dir) = git_dir_of(git, repo) else { return Err("the open folder is not a git checkout") };
    if text_of(git, &Request::new(Some(repo), REV_PARSE_QUIETLY.with(&[&format!("{commit}^{{commit}}")]))).is_empty() {
        return Err("saw does not have the tree to put back");
    }
    let Some(base) = head_commit(&RepositoryQueries::new(git, None, repo)) else { return Err("the open folder has no commit to put back from") };
    let place_for = || scratch.new_dir("a repository to compare files in", None).ok().map(|folder| folder.join("repo.git"));
    let Some(way) = place_for().and_then(|at| changes_in_the_way(git, repo, commit, &at)) else { return Err("saw could not tell whether uncommitted work could be kept") };
    if !way.blocking.is_empty() {
        return Err("uncommitted work would be overwritten, so the folder was not changed");
    }
    let Some(head) = small_utf8_text(&git_dir.join("HEAD")).map(|text| text.trim().to_string()) else { return Err("the folder was not changed: its HEAD could not be read") };
    let branch = head.strip_prefix("ref: ").map(|name| name.trim().to_string());
    let Some(before) = place_for().and_then(|at| uncommitted_paths(git, repo, &at)) else { return Err("the folder was not changed: its uncommitted work could not be read") };
    let mut prepared = PreparedMove::new(git, scratch, repo, &git_dir, &base, commit);
    prepared.keep = way.carryable.into_iter().collect();
    if !prepared.prepare() {
        return Err(NOT_PUT_BACK);
    }
    if let Some(branch) = &branch {
        if !update_refs(git, repo, &[(branch.clone(), commit.to_string(), base.clone())]) {
            return Err("the open folder changed while saw was putting it back");
        }
    }
    let new_head = if branch.is_some() { head.as_str() } else { commit };
    if prepared.apply(None) && write_head(&git_dir, new_head) {
        return Ok(());
    }
    if let Some(branch) = &branch {
        update_refs(git, repo, &[(branch.clone(), base.clone(), commit.to_string())]);
    }
    if prepared.undo(&before) { Err(NOT_PUT_BACK) } else { Err(PUT_BACK_LEFT_PART_WAY) }
}

/// Name a repository's git directory, None when git names no one folder.
pub(super) fn git_dir_of(git: &Git, repo: &Path) -> Option<PathBuf> {
    crate::governed::runs_from_the_folder::settings::git_dir_of(git, repo).filter(|path| !path.to_string_lossy().contains('\n') && path.is_dir())
}

/// Name the folder a repository keeps its objects in.
pub fn objects_of(git: &Git, repo: &Path) -> PathBuf {
    PathBuf::from(text_of(git, &Request::new(Some(repo), REV_PARSE_COMMON_DIR.call()))).join("objects")
}

/// Point a git directory's HEAD file at the text given. Tells whether it holds it.
pub(super) fn write_head(git_dir: &Path, text: &str) -> bool {
    if small_utf8_text(&git_dir.join("HEAD")).is_some_and(|now| now.trim() == text.trim()) {
        return true;
    }
    let line = if text.ends_with('\n') { text.to_string() } else { format!("{text}\n") };
    write::replace(&git_dir.join("HEAD"), line.as_bytes(), Mode::AsAPlainWrite, AtALink::Replace).is_ok()
}
