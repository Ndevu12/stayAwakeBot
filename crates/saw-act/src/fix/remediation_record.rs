//! The machine-read record of what one repository's fix did.

use saw_model::scan_report::dependency_actions::plain_lines;
use serde_json::{Value as Json, json};

use super::prepare::each_line;
use super::verdict::{BaseState, Checkout, FixVerdict};
use super::verdict_lines::{KEPT_PACKAGES_SHOWN, arrival_lines, base_not_fetched_line, checkout_sentence, hold_line, shown, suspicious_in_checkout_text, taken_out_lines, unchecked_merges_line};
use crate::remediation::preserve::Preserved;

/// The uncommitted work a run saved or could not save, None when there was nothing to save.
fn uncommitted(saved: &Preserved) -> Option<Json> {
    let nothing = saved.branch.is_empty() && saved.reason.is_empty() && saved.files == 0 && saved.withheld == 0 && saved.unsaved == 0 && saved.unread == 0;
    (!nothing).then(|| {
        json!({"branch": shown(&saved.branch, 120), "files": saved.files, "withheld": saved.withheld,
               "unsaved": saved.unsaved, "unread": saved.unread, "reason": shown(&saved.reason, 4000)})
    })
}

/// The sentences the record leaves for the operator.
fn left_for_review(verdict: &FixVerdict) -> Vec<String> {
    let mut items: Vec<String> = base_not_fetched_line(&verdict.base_fix).into_iter().collect();
    if matches!(verdict.checkout, Checkout::Unread | Checkout::NotClean) {
        items.push(checkout_sentence(verdict.checkout, &verdict.checkout_detail, false, true));
    }
    items.extend(verdict.checkout_detail.left_behind.iter().cloned());
    items.extend(verdict.checkout_detail.notes.iter().filter(|note| note.contains("could not")).cloned());
    if !verdict.history.holds.is_empty() && verdict.checkout != Checkout::Cleaned {
        items.push("your history still carries it:".to_string());
    }
    items.extend(verdict.history.holds.iter().map(|hold| hold_line(hold, &verdict.base_fix, "it")));
    items.extend(taken_out_lines(&verdict.arrivals, &verdict.base_fix, false).iter().map(|line| line.trim().to_string()));
    if !verdict.history.unread.is_empty() {
        items.push("git could not say what your history holds, so it is not called clean".to_string());
    }
    if !verdict.history.merges_left_unchecked.is_empty() {
        items.push(unchecked_merges_line(&verdict.history));
    }
    items.extend(arrival_lines(&verdict.arrivals, false));
    if !verdict.kept_packages.is_empty() {
        items.push("your project still declares known-malicious packages; to remove them:".to_string());
        items.extend(plain_lines(&verdict.kept_packages, KEPT_PACKAGES_SHOWN));
    }
    items.extend(verdict.review.iter().cloned());
    items.extend(suspicious_in_checkout_text(verdict).iter().flat_map(|text| each_line(text)));
    items.iter().filter(|item| !item.trim().is_empty()).map(|item| shown(item, 4000)).collect()
}

/// Describe what one repository's fix did, given no verdict for a run that stopped before reaching one.
pub fn remediation_record(repository: &str, verdict: Option<&FixVerdict>, decisions: &[Json]) -> Json {
    let Some(verdict) = verdict else {
        return json!({"repository": repository, "remediation": "failed", "cause": "error", "blocked_by": [],
                      "pull_request": null, "url": "", "partial": false, "branch": "", "base": "", "removed": [],
                      "history_holds_payload": false, "needs_review": [], "decisions": decisions});
    };
    let fix = &verdict.base_fix;
    let (remediation, cause) = if !fix.remediation.is_empty() {
        (fix.remediation.clone(), fix.cause.clone())
    } else {
        match fix.state {
            BaseState::NothingToFix | BaseState::SuspiciousOnly => ("skipped".to_string(), String::new()),
            BaseState::Prepared | BaseState::Partial => ("prepared".to_string(), String::new()),
            state => ("failed".to_string(), state.as_str().to_string()),
        }
    };
    let repository = if verdict.repository.is_empty() { repository } else { &verdict.repository };
    let mut record = json!({
        "repository": repository, "remediation": remediation, "cause": cause, "blocked_by": fix.blocked_by,
        "pull_request": fix.pull_request, "url": fix.pull_request_url, "partial": fix.state == BaseState::Partial,
        "branch": shown(&fix.branch, 120), "base": shown(&fix.base, 120),
        "removed": verdict.removed.iter().map(|path| saw_utils::safe_text::plain(path, 200)).collect::<Vec<_>>(),
        "history_holds_payload": !verdict.history.holds.is_empty() || !verdict.arrivals.taken_out_held.is_empty(),
        "needs_review": left_for_review(verdict), "decisions": decisions,
    });
    if let Some(saved) = uncommitted(&verdict.preserved) {
        record["uncommitted"] = saved;
    }
    record
}
