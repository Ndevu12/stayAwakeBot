//! Finds the actions and reusable workflows a workflow runs at a tag or branch, which their owner
//! can move, and not at a full commit.

use crate::matchers::MatchedFinding;
use crate::matchers::workflow::steps::{Workflow, action_of, line_holding, listed, steps, weakness};
use crate::signatures::Signature;

/// The owners of the actions GitHub itself publishes.
const GITHUB_OWNERS: [&str; 2] = ["actions", "github"];

/// Tells whether a text is a full commit: forty hexadecimal digits.
fn is_full_commit(reference: &str) -> bool {
    reference.len() == 40 && reference.chars().all(|digit| digit.is_ascii_hexdigit())
}

/// Tells whether a `uses:` value runs a fixed version: a full commit, or an image by its digest.
fn is_pinned(uses: &str) -> bool {
    if let Some(image) = uses.strip_prefix("docker://") {
        return image.split_once("@sha256:").is_some_and(|(_, digest)| digest.len() == 64 && digest.chars().all(|digit| digit.is_ascii_hexdigit()));
    }
    uses.rsplit_once('@').is_some_and(|(_, reference)| is_full_commit(reference.trim()))
}

/// Tells whether GitHub publishes the action a `uses:` value names.
fn is_githubs_own(uses: &str) -> bool {
    action_of(uses).is_some_and(|action| GITHUB_OWNERS.iter().any(|owner| action.split('/').next() == Some(*owner)))
}

/// Gives one finding for the unpinned references of one owner group, listing up to five of them.
fn finding_for(signature: &Signature, workflow: &Workflow<'_>, unpinned: &[String]) -> Option<MatchedFinding> {
    let first = unpinned.first()?;
    let line = line_holding(workflow.text, &["uses:", first], 0);
    Some(weakness(signature, workflow, format!("not pinned to a full commit: {}", listed(unpinned)), line))
}

/// Finds the unpinned actions of a workflow: one finding for GitHub's own, one for every other owner.
pub fn findings<'s>(workflow: &Workflow<'_>, by_kind: &dyn Fn(&str) -> Option<&'s Signature>) -> Vec<MatchedFinding> {
    let (mut githubs, mut others): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    for step in steps(workflow.document) {
        let Some(uses) = step.uses.filter(|uses| !uses.starts_with("./") && !uses.contains("${{") && !uses.is_empty()) else { continue };
        if is_pinned(&uses) {
            continue;
        }
        let group = if is_githubs_own(&uses) { &mut githubs } else { &mut others };
        if !group.contains(&uses) {
            group.push(uses);
        }
    }
    let mut found = Vec::new();
    for (kind, unpinned) in [("action-not-pinned-to-a-commit", &others), ("github-action-not-pinned-to-a-commit", &githubs)] {
        if let Some(signature) = by_kind(kind) {
            found.extend(finding_for(signature, workflow, unpinned));
        }
    }
    found
}
