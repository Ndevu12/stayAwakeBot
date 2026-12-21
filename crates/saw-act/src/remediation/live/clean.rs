//! Removes or strips each path a set of findings condemns, while it still carries the payload.

use std::path::Path;

use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::result::LiveResult;
use crate::remediation::changes::{Applying, ChangeAction, ChangeError, GitignoreMarkers, plan};
use crate::remediation::oracle::{ABSENT, ContentJudge, REFUSED, still_condemned};

/// Remove from `root` what the findings condemn, and say what became of each path.
pub fn clean(root: &Path, findings: &[Finding], markers: &GitignoreMarkers, judge: &dyn ContentJudge) -> Result<LiveResult, ChangeError> {
    let changes = plan(findings);
    let mut result = LiveResult::default();
    if changes.is_empty() {
        return Ok(result);
    }
    let condemned = |path: &str| still_condemned(root, path, judge).to_string();
    let applying = Applying { root, rollback: None, gitignore_markers: markers, condemned: Some(&condemned) };
    let mut skipped = Vec::new();
    let applied = applying.apply(&changes, &mut |path, reason| skipped.push((SurrogateText::from(path), reason.to_string())))?;
    for (path, reason) in skipped {
        match reason.as_str() {
            ABSENT => result.absent.push(path),
            REFUSED => result.refused.push(path),
            _ => result.unread.push(path),
        }
    }
    for change in applied {
        if change.action == ChangeAction::Remove {
            result.removed.push(SurrogateText::from(change.path));
        } else {
            result.stripped.push(SurrogateText::from(change.path));
        }
    }
    Ok(result)
}
