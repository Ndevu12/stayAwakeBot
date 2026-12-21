//! `saw fix`'s outcome line for a submit, the partial mark on every path, and the fix branches it
//! leaves for `saw discard`.

use saw_model::fix_report::submit_result::{SubmitKind, SubmitResult};

use super::refusal_messages::{pr_refusal_message, push_failure_message};

/// The mark a partial fix carries when its outcome line leaves it out.
pub const PARTIAL_MARK: &str = "  [PARTIAL — manual review required]";

/// Render a submit into `saw fix`'s outcome line, a partial fix is marked on every path, and a
/// branch pushed with no pull request is named with the command that removes it.
pub fn render_submit(result: &SubmitResult, slug: &str, base: &str, partial: bool, branch: &str) -> String {
    let (text, marked) = submit_text(result, slug, base, partial);
    let text = text + &left_without_a_pull_request(result, slug, base, branch);
    if marked || !partial { text } else { text + PARTIAL_MARK }
}

/// Name the step that removes saw's fix branches once the base is clean.
fn discard_step(base: &str, holder: &str, several: bool) -> String {
    let them = if several { "them" } else { "it" };
    format!("once '{base}' is clean, remove {them} with `saw discard --branch --remote {holder}`")
}

/// Name the fix branch a submit pushed but opened no pull request for.
fn left_without_a_pull_request(result: &SubmitResult, slug: &str, base: &str, branch: &str) -> String {
    if branch.is_empty() || !matches!(result.kind, SubmitKind::PullRequestNotCreated | SubmitKind::ForkPullRequestNotCreated) {
        return String::new();
    }
    let fork = result.fork_slug.as_deref().filter(|fork| !fork.is_empty());
    let holder = match (result.kind, fork) {
        (SubmitKind::ForkPullRequestNotCreated, Some(fork)) => fork,
        _ => slug,
    };
    format!("; '{branch}' stays on {holder} with no pull request and carries the history of '{base}'; {}", discard_step(base, holder, false))
}

/// Name saw's earlier fix branches for a base that no longer fit it, which the fix passed over.
pub fn passed_over_lines(slug: &str, base: &str, branch: &str, passed: &[String]) -> String {
    if passed.is_empty() {
        return String::new();
    }
    let named = passed.iter().map(|name| format!("'{name}'")).collect::<Vec<_>>().join(", ");
    let fits = if passed.len() == 1 { "no longer fits" } else { "no longer fit" };
    format!("\n    {named} {fits} '{base}', so the fix went to '{branch}'; {}", discard_step(base, slug, true))
}

/// Say what a submit did, and whether that already carries the partial mark.
fn submit_text(result: &SubmitResult, slug: &str, base: &str, partial: bool) -> (String, bool) {
    let semi = if partial { "PARTIAL (manual review required); " } else { "" };
    let dash = if partial { "PARTIAL (manual review required) — " } else { "" };
    let number = result.number.map(|number| number.to_string()).unwrap_or_else(|| "None".into());
    let fork = result.fork_slug.clone().unwrap_or_else(|| "None".into());
    let url = &result.url;
    match result.kind {
        SubmitKind::PullRequest if result.updated => (format!("{slug}: {semi}updated existing PR #{number} ({url}) — no duplicate"), true),
        SubmitKind::PullRequest => (format!("{slug}: {semi}opened PR #{number} ({url})"), true),
        SubmitKind::PullRequestNotCreated => {
            let fallback = "branch pushed but PR API call failed (network/SSL or token scope)";
            (format!("{slug}: {}", pr_refusal_message(result.pr_reason.as_deref(), fallback)), false)
        }
        SubmitKind::ForkPullRequest => {
            let verb = if result.updated { "updated existing fork PR" } else { "opened fork PR" };
            (format!("{slug}: {dash}{verb} #{number} ({url}) from {fork}"), true)
        }
        SubmitKind::ForkNotReady => (format!("{slug}: forked to {fork} but it wasn't ready in time — retry later"), false),
        SubmitKind::ForkPullRequestNotCreated => (format!("{slug}: pushed to fork {fork} but PR creation failed (check token scope)"), false),
        SubmitKind::Floor => floor_text(result, slug, base, dash),
    }
}

/// Say what a refused push left instead: the patch, the issue, or only the refusal.
fn floor_text(result: &SubmitResult, slug: &str, base: &str, dash: &str) -> (String, bool) {
    let mut bits = Vec::new();
    if let Some(patch) = &result.patch_path {
        let name = patch.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        bits.push(format!("saved the fix as a patch at {} (apply on '{base}' with `git am {name}`)", patch.display()));
    }
    if let Some(note) = result.issue_note.as_ref().filter(|note| !note.is_empty()) {
        bits.push(note.clone());
    }
    let reason = result.push_reason.as_deref().filter(|reason| !reason.is_empty());
    if bits.is_empty() {
        return match reason {
            Some(reason) => (format!("{slug}: {dash}{}", push_failure_message(reason)), true),
            None => (format!("{slug}: branch push failed (check token write scope)"), false),
        };
    }
    let head = reason.map(push_failure_message).unwrap_or_else(|| "push rejected (no write access, or the branch requires signed commits?)".into());
    (format!("{slug}: {dash}{head} — {}.", bits.join("; ")), true)
}
