//! Removes from the prepared branch the files the operator chose to take out, where it holds them as their delivery added them.

use std::io;
use std::path::Path;

use saw_git::Git;
use saw_git::history::GitRepo;
use saw_git::history::reads::ObjectReads;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::build_parts::Applied;
use super::verdict::TakenOut;
use crate::remediation::changes::remove_paths;
use crate::remediation::delivery::came_after;

/// Where the chosen files are taken out: the repository, the fix branch's tip commit and the fix checkout's folder.
pub struct TakingOut<'a> {
    pub git: &'a Git,
    pub repo: &'a Path,
    pub tip: &'a str,
    pub root: &'a Path,
}

/// Remove each chosen file the fix branch holds at the blob its delivery added, by that delivery or a commit after it, giving the changes and the files git could not read.
pub fn take_out_arrivals(at: &TakingOut<'_>, versions: &[TakenOut], rollback: &Path) -> io::Result<(Vec<Applied>, Vec<String>)> {
    let checkout = GitRepo::new(at.repo, at.git, None);
    let mut wanted: Vec<SurrogateText> = Vec::new();
    let mut not_read: Vec<String> = Vec::new();
    for (path, blob, forms) in versions {
        let shown = path.with_surrogates_replaced();
        let Some(entry) = checkout.entry_at(at.tip, path) else {
            not_read.push(format!("every copy of {shown}"));
            continue;
        };
        if entry.is_none_or(|entry| entry.oid != *blob) {
            continue;
        }
        match came_after(&checkout, path, forms, at.tip) {
            None => not_read.push(format!("which copies of {shown} came with the malware")),
            Some(true) => wanted.push(path.clone()),
            Some(false) => {}
        }
    }
    let taken = remove_paths(at.root, &wanted, rollback, "added in the same commit as the malware")?;
    Ok((taken.iter().map(|change| Applied::new(change.action.name(), &change.path, &change.detail)).collect(), not_read))
}
