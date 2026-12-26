//! Names the files the last commit still stores infected under a name only a link in the checkout gives them.

use std::path::Path;

use saw_git::Git;
use saw_git::history::GitRepo;
use saw_git::history::deliveries::commit_named;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::plain;

use super::history::{LinkedFiles, stored_entry};
use crate::remediation::linked_folders::{ByEveryName, LinkedFolders};
use crate::remediation::oracle::ContentJudge;

/// Say which files opened through links of the checkout the last commit still stores infected, without the link that opens them.
pub(super) fn still_committed(git: &Git, repo: &Path, opened_here: LinkedFolders, judge: &dyn ContentJudge) -> Vec<String> {
    let objects = GitRepo::new(repo, git, None);
    let head = commit_named(&objects, "HEAD");
    if head.is_empty() {
        return Vec::new();
    }
    let linked_there = LinkedFiles::followed_in(&objects, &head, opened_here.names(), |_, _, _| true, |_, _| true).unwrap_or_default();
    let only_here = opened_here.only(|file, name| file != name && !linked_there.files_behind(name).any(|there| there == file));
    let judge = ByEveryName { judge, linked: &only_here };
    let is_infected = |file: &SurrogateText| match stored_entry(&objects, "HEAD", file) {
        Ok(None) => false,
        Ok(Some(entry)) => objects.blob_bytes(&entry.oid).is_none_or(|content| judge.confirms(&content, &file.with_surrogates_replaced(), false).is_some()),
        Err(_) => true,
    };
    let told = |file: &SurrogateText| Some(format!("still in your last commit: {} ({}, through a link in your checkout) — commit what saw changed in it", plain(file, 200), only_here.opened_as(file)?));
    only_here.files().filter(|file| is_infected(file)).filter_map(told).collect()
}
