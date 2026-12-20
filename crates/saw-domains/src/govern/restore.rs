//! `saw govern restore`: puts the open folder back on the commit saw let in, keeping uncommitted
//! work, and records it the way a check is recorded.

use std::path::Path;

use saw_git::governed::in_progress::restore as put_back;
use saw_model::documents::govern::GovernField;
use saw_platform::env::Environment;

use super::apply::{Governing, with_governing};
use super::held::absolute;
use super::let_in_records::let_in_commit;
use super::prepare::{Answer, CLEAN, INCOMPLETE};
use super::verdict::fingerprint;

const NOTHING_TO_PUT_BACK: &str = "saw has not let a tree into this folder, so there is nothing to put back";

/// Put the open folder back on the commit saw let in, or say why the folder is unchanged.
pub fn restore(repo: &str, config: Option<&str>, environment: &Environment) -> Answer {
    with_governing(environment, |governing| restore_with(governing, Path::new(repo), config)).unwrap_or_else(|| not_restored("the open folder could not be read"))
}

fn restore_with(governing: &Governing<'_>, repo: &Path, config: Option<&str>) -> Answer {
    let policy = fingerprint(governing, config);
    let Some(let_in) = let_in_commit(governing.records, governing.stores, repo, policy.as_ref()) else {
        governing.status.write(repo, "finished", None, &[NOTHING_TO_PUT_BACK.into()], None);
        return not_restored(NOTHING_TO_PUT_BACK);
    };
    governing.status.write(repo, "checking", None, &[], Some("putting the folder back"));
    let open = absolute(repo);
    let open = std::fs::canonicalize(&open).unwrap_or(open);
    if let Err(reason) = put_back(governing.git, governing.scratch, &open, &let_in) {
        governing.status.write(repo, "finished", None, &[reason.into()], None);
        return not_restored(reason);
    }
    governing.status.write(repo, "applied", Some("clean"), &[], None);
    (vec![GovernField::Restored(true), GovernField::Commit(let_in)], CLEAN)
}

fn not_restored(reason: &str) -> Answer {
    (vec![GovernField::Restored(false), GovernField::Reason(reason.into())], INCOMPLETE)
}
