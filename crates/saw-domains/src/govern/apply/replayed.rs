//! Writes a judged replay into the open folder with saw's writers, then records what was let in.

use std::path::Path;

use saw_git::governed::apply::write;
use saw_git::governed::holding;
use saw_utils::data_value::Value;

use super::super::let_in_writes::{remember_accepted, remember_applied, remember_blobs, remember_clean};
use super::super::prepare::Answer;
use super::written_state::written_of;
use super::{BROUGHT_IN, Governing, NOT_BROUGHT_IN, applied, is_set, not_brought_in, text};

/// Write a judged replay into the open folder, with the verdict the user let in when they let in a
/// held update.
pub(super) fn apply_replayed(governing: &Governing<'_>, repo: &Path, into: &Path, state: &Value, accepted: Option<&str>) -> Answer {
    let (Some(written), Some(commit)) = (written_of(state), text(state, "commit")) else { return applied(false, "the checked update could not be read", NOT_BROUGHT_IN) };
    holding::claim(into);
    let paths: Vec<Vec<u8>> = written.files.iter().map(|(rel, _, _)| rel.clone()).collect();
    governing.status.write_applying(repo, &written.base, &commit, &paths);
    if let Err(reason) = write(governing.git, governing.scratch, &written) {
        return not_brought_in(governing, repo, &reason);
    }
    let (records, stores, top) = (governing.records, governing.stores, written.top.as_path());
    if let Some(verdict) = accepted {
        let moved_to = text(state, "moved_to").filter(|moved_to| !moved_to.is_empty()).unwrap_or(commit);
        remember_accepted(records, stores, top, &moved_to, verdict);
        governing.status.write(repo, "applied", Some(verdict), &[format!("you let in an update saw found {verdict}")], None);
        return applied(true, "", BROUGHT_IN);
    }
    if let Some(mark) = text(state, "clean_mark").filter(|_| is_set(state.get("clean_mark"))) {
        remember_clean(records, stores, top, &mark);
    }
    if let Some(mark) = text(state, "applied_mark").filter(|_| is_set(state.get("applied_mark"))) {
        remember_applied(records, stores, top, &mark);
    }
    let let_in: Vec<Value> = state.get("let_in").and_then(|listed| listed.as_list().map(|listed| listed.iter().collect())).unwrap_or_default();
    remember_blobs(records, stores, top, &let_in, &text(state, "policy").unwrap_or_default());
    governing.status.write(repo, "applied", text(state, "verdict").as_deref(), &[], None);
    applied(true, "", BROUGHT_IN)
}
