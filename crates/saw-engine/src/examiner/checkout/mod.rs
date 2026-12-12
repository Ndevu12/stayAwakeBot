//! Reads what a checkout holds beside its files: the backups a cleanup left unchanged, the copies
//! an older fix kept, and what the repository stores beyond the files checked out.

mod entries;
mod history_scope;
mod kept_copies;
mod residue;

pub use history_scope::CHECKED_OUT_ONLY;

use std::path::Path;

use saw_git::repository_queries::RepositoryQueries;

use crate::examiner::local::GitAccess;
use crate::judge::{CheckoutEvidence, RepositoryEvidence};

const SAW_FOLDER: &str = ".saw";
const ROLLBACK_NAME: &str = "rollback";
const ROLLBACK_FOLDER: &str = ".saw/rollback";

/// Read what a checkout holds beside its files. Takes the folder read and the git to ask, None for
/// a reading that asks none. Returns the evidence.
pub fn checkout_evidence(root: &Path, git: Option<GitAccess<'_>>) -> CheckoutEvidence {
    let residue = residue::cleanup_residue(root);
    let repository = git.map(|access| {
        let queries = RepositoryQueries::new(access.git, access.pass, root);
        RepositoryEvidence { kept_copies: kept_copies::proven(&queries, root), history_note: history_scope::note(&queries) }
    });
    CheckoutEvidence { residue, repository }
}
