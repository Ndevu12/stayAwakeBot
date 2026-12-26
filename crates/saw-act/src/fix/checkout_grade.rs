//! Grades what a checkout pass did to the operator's checkout.

use std::collections::BTreeSet;

use saw_platform::os_text::os_text;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::plain;

use super::suspicious_in_checkout::SuspiciousInCheckout;
use super::verdict::{Checkout, CheckoutDetail};
use crate::remediation::live::CheckoutResult;

/// Name each changed file a tool opens through a link, with the names it opens it by.
fn changed_behind_links(result: &CheckoutResult) -> Vec<String> {
    let changed = result.removed.removed.iter().chain(&result.removed.stripped);
    changed.filter_map(|file| Some(format!("{} ({})", plain(file, 200), result.linked.opened_as(file)?))).collect()
}

/// Grade what a run did to the checkout, with the counts and names its line is rendered from.
pub fn checkout_of(result: &CheckoutResult) -> (Checkout, CheckoutDetail) {
    let mut reasons: Vec<String> = Vec::new();
    if !result.failure.is_empty() {
        reasons.push(result.failure.clone());
    }
    reasons.extend(result.settings_left.iter().cloned());
    if !result.staged.is_empty() {
        reasons.push(format!("{} of them are staged", result.staged.len()));
    }
    let left_behind = &result.removed.left_behind;
    if !left_behind.is_empty() {
        let files: BTreeSet<_> = left_behind.iter().map(|(_, file)| file).collect();
        reasons.push(format!("{} infected file(s) a removed link led to are still on your disk", files.len()));
    }
    let left_behind = left_behind.iter().map(|(link, file)| {
        format!("read this file, and delete it when nothing needs it: {} (was opened as {})", plain(&os_text(file.as_os_str()), 1000), plain(link, 200))
    }).collect();
    let mut notes: Vec<String> = Vec::new();
    if let Some(note) = result.report.as_ref().map(|report| report.note().with_surrogates_replaced()).filter(|note| !note.is_empty()) {
        notes.push(note);
    }
    let kept = result.kept.note();
    if !kept.is_empty() {
        if result.kept.blocked { reasons.push(kept) } else { notes.push(kept) }
    }
    if !result.unstaged.is_empty() {
        notes.push(format!("took {} confirmed file(s) out of your staged changes", result.unstaged.len()));
    }
    if !result.index_unread.is_empty() {
        notes.push(format!("git could not say what its index holds ({})", result.index_unread));
    }
    if !result.copies_removed.is_empty() {
        notes.push(format!(
            "removed {} file(s) an older `saw fix` kept as copies of files whose fix is committed",
            result.copies_removed.len()
        ));
    }
    if !result.copies_left.is_empty() {
        let named: Vec<String> = result.copies_left.iter().map(|path| plain(&SurrogateText::from(path.as_str()), 200)).collect();
        notes.push(format!(
            "could not remove {} file(s) an older `saw fix` kept as copies: {}",
            result.copies_left.len(),
            named.join(", ")
        ));
    }
    let named = |paths: &[SurrogateText]| paths.iter().map(|path| plain(path, 200)).collect::<Vec<_>>().join(", ");
    if !result.removed.led_to.is_empty() {
        notes.push(format!("removed, because a removed link led to it: {}", named(&result.removed.led_to)));
    }
    let accepted = &result.accepted_behind_links;
    let accepted: Vec<String> = accepted.files().filter_map(|file| Some(format!("{} ({})", plain(file, 200), accepted.opened_as(file)?))).collect();
    if !accepted.is_empty() {
        notes.push(format!("left, because your allowlist accepts it: {}", accepted.join(", ")));
    }
    let changed_behind_links = changed_behind_links(result);
    if !changed_behind_links.is_empty() {
        notes.push(format!("changed behind a link: {}", changed_behind_links.join(", ")));
    }
    let behind_a_link: Vec<SurrogateText> = result.behind_a_link.iter().chain(&result.unjudged_links).chain(&result.copies_behind_a_link).cloned().collect();
    if !behind_a_link.is_empty() {
        notes.push(format!("left for you to check, because it is reached through a link: {}", named(&behind_a_link)));
    }
    let still_in = result.still_in();
    let detail = CheckoutDetail {
        removed: result.removed.removed.len(),
        stripped: result.removed.stripped.len(),
        still_in: still_in.clone(),
        unread: result.removed.unread.clone(),
        reasons,
        left_behind,
        notes,
        suspicious: SuspiciousInCheckout { count: result.suspicious.len(), ..SuspiciousInCheckout::default() },
    };
    if result.unread() {
        return (Checkout::Unread, detail);
    }
    if !result.complete() {
        return (Checkout::NotClean, detail);
    }
    (if result.infected() { Checkout::Cleaned } else { Checkout::Clean }, detail)
}
