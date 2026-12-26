//! Scans a repository with no working tree the way a checkout of its current commit is scanned.

use saw_git::history::GitRepo;
use saw_git::history::deliveries::commit_named;
use saw_git::history::reads::{ObjectReads, SYMLINK_MODE};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::commit_copy::CommitCopy;
use super::{LocalScan, Reading};
use crate::examiner::local::GitAccess;
use crate::judge::Judgement;
use crate::planner::PlannedTarget;

const LINKS_NOT_FOLLOWED: &str = "the links of this repository, whose files could not be checked out";

impl LocalScan<'_> {
    /// Scan a bare repository through a copy of its current commit. Its files are read one by one where git cannot write the copy.
    pub(super) fn scan_bare_repository(&self, planned: &PlannedTarget, display: &SurrogateText, access: GitAccess<'_>) -> Judgement {
        let one_by_one = || self.scan_reading(planned, planned, display, Reading::StoredTree);
        let repo = GitRepo::new(&planned.root, access.git, access.pass);
        if repo.holds_a_commit() != Some(true) {
            return one_by_one();
        }
        let Some(copy) = CommitCopy::written_over(None, access.git, access.scratch, &planned.root, &commit_named(&repo, "HEAD")) else {
            let holds_a_link = repo.entries_at("HEAD", None).is_some_and(|held| held.iter().any(|(_, entry)| entry.mode == SYMLINK_MODE));
            let mut judged = one_by_one();
            judged.add_unread(holds_a_link.then(|| LINKS_NOT_FOLLOWED.to_string()));
            return judged;
        };
        let judged = match copy.in_place_of_a_bare_repository(planned) {
            Some(in_place) => self.scan_reading(planned, &in_place, display, Reading::OnDisk),
            None => one_by_one(),
        };
        copy.release(access.scratch);
        judged
    }
}
