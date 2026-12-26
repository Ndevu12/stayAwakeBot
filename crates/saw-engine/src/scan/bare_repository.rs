//! Finds in a bare repository what the links of its current commit open in a checkout.

use saw_detect::signatures::Signatures;
use saw_git::history::GitRepo;
use saw_git::history::deliveries::commit_named;
use saw_git::history::reads::{ObjectReads, SYMLINK_MODE};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::commit_copy::CommitCopy;
use super::copied_paths::CopiedPaths;
use super::one_place_two_names::without_less_sure_ones;
use super::unknown_bareness::with_the_files_on_disk;
use super::{ASKS_GIT_ABOUT_THE_TREE, LocalScan, Reading};
use crate::examiner::examine::examine;
use crate::judge::Evidence;
use crate::planner::PlannedTarget;

const LINKS_NOT_FOLLOWED: &str = "the links of this repository, whose files could not be checked out";

impl LocalScan<'_> {
    /// Add what a copy of the current commit gives to what a bare repository gave, when the commit holds a link.
    pub(super) fn with_the_links_of_a_bare_repository(&self, mut stored: Evidence, planned: &PlannedTarget, display: &SurrogateText, chosen: &Signatures) -> Evidence {
        let Some(access) = self.git.filter(|_| !stored.out_of_time) else { return stored };
        let repo = GitRepo::new(&planned.root, access.git, access.pass);
        if !repo.entries_at("HEAD", None).is_some_and(|held| held.iter().any(|(_, entry)| entry.mode == SYMLINK_MODE)) {
            return stored;
        }
        let Some(copy) = CommitCopy::written_over(None, access.git, access.scratch, &planned.root, &commit_named(&repo, "HEAD")) else {
            stored.read_errors.push(LINKS_NOT_FOLLOWED.to_string());
            return stored;
        };
        let linked = copy.in_place_of(planned).map(|in_place| {
            let of_files = chosen.only(|name| name != ASKS_GIT_ABOUT_THE_TREE && self.runs_on(name, &in_place));
            let mut linked = examine(&self.target_of(&in_place, display, Reading::OnDisk), self.matchers, &of_files);
            linked.name_the_repository(&CopiedPaths::new(&in_place.root, &planned.root));
            linked.read_errors.retain(|why| !stored.read_errors.contains(why));
            linked
        });
        copy.release(access.scratch);
        match linked {
            Some(linked) => with_the_files_on_disk(without_less_sure_ones(stored, &linked), linked),
            None => stored,
        }
    }
}
