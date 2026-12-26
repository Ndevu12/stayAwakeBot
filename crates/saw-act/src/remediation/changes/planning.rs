//! Chooses the change that repairs each confirmed finding, without touching the disk.

use std::collections::HashMap;
use std::path::{Component, Path};

use saw_detect::tool_names::file_name_ends_with;
use saw_model::finding::{Confidence, Finding, Remediation};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::{Change, ChangeAction};

/// Tell whether a confirmed finding has an automatic repair.
pub fn is_auto_fixable(finding: &Finding) -> bool {
    finding.confidence == Confidence::Confirmed
        && matches!(finding.remediation, Remediation::RemoveFile | Remediation::RemoveForeignVscode | Remediation::StripVscodeSettings | Remediation::StripGitignoreMarkers)
}

/// Tell whether a path names the folder itself or its parent once its `.` parts are dropped.
fn names_this_folder_or_its_parent(path: &str) -> bool {
    let parts: Vec<Component<'_>> = Path::new(path).components().filter(|part| *part != Component::CurDir).collect();
    parts.is_empty() || parts == [Component::ParentDir]
}

/// The change that repairs one confirmed finding, None when it has no automatic repair.
pub fn repair_for(finding: &Finding) -> Option<Change> {
    if !is_auto_fixable(finding) {
        return None;
    }
    let named = finding.path.with_surrogates_replaced();
    if named.is_empty() || names_this_folder_or_its_parent(&named) {
        return None;
    }
    let change = |action, detail: &str| Some(Change { action, path: finding.path.clone(), detail: detail.into() });
    let strip_settings = || change(ChangeAction::StripSettings, "remove allowAutomaticTasks/tasks");
    match finding.remediation {
        Remediation::RemoveForeignVscode if file_name_ends_with(&named, "tasks.json") => change(ChangeAction::Remove, "VS Code auto-run task harness"),
        Remediation::RemoveForeignVscode if file_name_ends_with(&named, "settings.json") => strip_settings(),
        Remediation::StripVscodeSettings => strip_settings(),
        Remediation::RemoveForeignVscode => None,
        Remediation::StripGitignoreMarkers => change(ChangeAction::StripGitignore, &finding.description.chars().take(60).collect::<String>()),
        _ => change(ChangeAction::Remove, &finding.description.chars().take(60).collect::<String>()),
    }
}

/// The changes the findings call for, one per action and path, the last finding's note kept.
pub fn plan(findings: &[Finding]) -> Vec<Change> {
    let mut changes: Vec<Change> = Vec::new();
    let mut place_of: HashMap<(ChangeAction, SurrogateText), usize> = HashMap::new();
    for change in findings.iter().filter_map(repair_for) {
        match place_of.get(&(change.action, change.path.clone())) {
            Some(place) => changes[*place] = change,
            None => {
                place_of.insert((change.action, change.path.clone()), changes.len());
                changes.push(change);
            }
        }
    }
    changes
}
