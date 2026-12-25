//! Replaces a commit with one that has the payload removed: the same parents, message and author,
//! and its own tree corrected only at the flagged paths.

use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::rewrite::{Refused, rewrite_commit};
use crate::Git;
use crate::history::GitRepo;
use crate::history::reads::ObjectReads;
use crate::write::commit_signing::RewriteSigning;
use crate::write::replacement::{Replacement, StillCarries, replacement_tree, short};

/// Write `commit` with the flagged paths corrected, committed by `committer` when given and signed
/// as `signing` decides, or say why it was not.
#[allow(clippy::too_many_arguments)]
pub fn replacement_commit(git: &Git, scratch: &Scratch, repo: &Path, commit: &str, flagged_paths: &[SurrogateText], signing: &RewriteSigning, still_carries: Option<StillCarries>, committer: Option<(&str, &str)>) -> Result<Replacement, Refused> {
    let mut corrected = replacement_tree(git, scratch, repo, commit, flagged_paths, still_carries)?;
    let unread = || Refused { kind: "unreadable", reason: format!("the parents of {} could not be read", short(commit)) };
    let parents = GitRepo::new(repo, git, None).parents(commit).ok_or_else(unread)?;
    let written = rewrite_commit(git, scratch, repo, commit, &corrected.tree, &parents, signing, committer)?;
    (corrected.commit, corrected.keeps_its_author) = (written.commit, written.keeps_its_author);
    Ok(corrected)
}
