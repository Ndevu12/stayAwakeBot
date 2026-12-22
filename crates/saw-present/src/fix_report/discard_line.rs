//! What a discard says it did to one repository's fix branches.

use saw_model::fix_branch::FIX_BRANCH;

/// What a discard of one repository's fix branches did: the branches it deleted and failed to delete, and what it learned of the origin.
pub struct DiscardDone<'a> {
    pub deleted: &'a [String],
    pub failed: &'a [String],
    pub origin_unchecked: bool,
    pub never_pushed: bool,
}

/// Say what a discard did for the repository named.
pub fn discard_line(name: &str, done: &DiscardDone<'_>) -> String {
    let origin_note = if done.origin_unchecked { "; could not check origin for a copy" } else { "" };
    if !done.failed.is_empty() {
        return format!("{name}: FAILED to delete {}{}{origin_note}", done.failed.join(", "), deleted_too(done.deleted));
    }
    if !done.deleted.is_empty() {
        let mut note = if done.deleted.iter().any(|branch| branch.starts_with("remote")) { " (PR auto-closed)".to_string() } else { String::new() };
        if done.never_pushed {
            note.push_str(if done.deleted.len() == 1 { " (it was never pushed)" } else { " (none was ever pushed)" });
        }
        return format!("{name}: discarded {}{note}{origin_note}", done.deleted.join(", "));
    }
    if done.origin_unchecked {
        return format!("{name}: no local '{FIX_BRANCH}' branch; could not check origin for one");
    }
    format!("{name}: no '{FIX_BRANCH}' branch — nothing to discard")
}

/// Say that a local fix branch a checkout may have checked out was kept.
pub fn kept_branch_line(name: &str, deleted: &[String], failed: &[String]) -> String {
    format!("{name}: FAILED to delete {} — is it checked out?{}", failed.join(", "), deleted_too(deleted))
}

/// Say that a repository with no GitHub origin has no pull request to close.
pub fn no_pull_request_line(name: &str) -> String {
    format!("{name}: no GitHub origin — no PR to discard")
}

fn deleted_too(deleted: &[String]) -> String {
    if deleted.is_empty() { String::new() } else { format!("; deleted {}", deleted.join(", ")) }
}
