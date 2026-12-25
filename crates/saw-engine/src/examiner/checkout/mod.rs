//! Reads what a checkout holds beside its files: the backups a cleanup left unchanged, the copies
//! an older fix kept, and what the repository stores beyond the files checked out.

mod entries;
mod history_scope;
pub mod kept_copies;
mod residue;

pub use history_scope::CHECKED_OUT_ONLY;

use std::path::Path;

use saw_git::repository_queries::RepositoryQueries;

use crate::examiner::local::GitAccess;
use crate::judge::{CheckoutEvidence, RepositoryEvidence};

const SAW_FOLDER: &str = ".saw";
const ROLLBACK_NAME: &str = "rollback";
const ROLLBACK_FOLDER: &str = ".saw/rollback";

/// Read what a checkout holds beside its files, git asked about the folder or, for a copy, about the
/// repository and revision it stands for.
pub fn checkout_evidence(root: &Path, git: Option<GitAccess<'_>>, stands_for: Option<(&Path, &str)>) -> CheckoutEvidence {
    let residue = residue::cleanup_residue(root);
    let repository = git.map(|access| {
        let queries = match stands_for {
            Some((repository, revision)) => RepositoryQueries::new(access.git, access.pass, repository).at_revision(revision),
            None => RepositoryQueries::new(access.git, access.pass, root),
        };
        RepositoryEvidence { kept_copies: kept_copies::proven(&queries, root), history_note: history_scope::note(&queries) }
    });
    CheckoutEvidence { residue, repository }
}
