//! Removes or strips each path a set of findings condemns, while it still carries the payload.

use std::path::Path;

use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::plain;

use super::result::LiveResult;
use crate::remediation::changes::{Applying, ChangeAction, GitignoreMarkers, plan};
use crate::remediation::oracle::{ABSENT, ContentJudge, REFUSED, still_condemned};

/// Remove from `root` what the findings condemn, and say what became of each path. One that could
/// not be acted on counts as refused, its reason given beside the result.
pub fn clean(root: &Path, findings: &[Finding], markers: &GitignoreMarkers, judge: &dyn ContentJudge) -> (LiveResult, Vec<String>) {
    let condemned = |path: &SurrogateText| still_condemned(root, path, judge).to_string();
    let applying = Applying { root, rollback: None, gitignore_markers: markers, condemned: Some(&condemned) };
    let (mut result, mut failures) = (LiveResult::default(), Vec::new());
    for change in plan(findings) {
        if result.led_to.contains(&change.path) {
            continue;
        }
        let mut skipped = None;
        let acted = applying.apply(std::slice::from_ref(&change), &mut |_, reason| skipped = Some(reason.to_string()));
        if let Err(error) = &acted {
            failures.push(format!("{} could not be cleaned ({error})", plain(&change.path, 200)));
        }
        let led_to = acted.iter().flatten().filter(|done| done.path != change.path).map(|done| done.path.clone());
        result.led_to.extend(led_to.clone());
        result.removed.extend(led_to);
        let became = match (&acted, skipped.as_deref()) {
            (Err(_), _) | (_, Some(REFUSED)) => &mut result.refused,
            (_, Some(ABSENT)) => &mut result.absent,
            (_, Some(_)) => &mut result.unread,
            (_, None) if change.action == ChangeAction::Remove => &mut result.removed,
            (_, None) => &mut result.stripped,
        };
        became.push(change.path);
    }
    (result, failures)
}
