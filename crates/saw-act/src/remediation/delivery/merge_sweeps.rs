//! What removing an evil merge takes out of each commit a confirmed finding names.

use std::collections::BTreeSet;

use saw_git::history::GitRepo;
use saw_git::history::deliveries::{commit_named, files_under};
use saw_git::merge::Unread;
use saw_model::finding::{Confidence, Finding, Remediation};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::brought::born_at_merge;
use super::ordered::{Ordered, add_each_once, short};
use super::tree_paths::{folder_of, is_within};

/// A reported commit that resolves to none.
pub const UNRESOLVED: &str = "unresolved";
/// Something git could not read.
pub const UNREAD: &str = "unread";

/// Each commit's paths taken out without asking and the confirmed payloads among them, each commit's unparented files put to the operator, and what failed, in the findings' order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergeSweeps {
    pub swept: Ordered<SurrogateText>,
    pub payload: Ordered<SurrogateText>,
    pub left_to_ask: Ordered<SurrogateText>,
    pub failed: Vec<(&'static str, String)>,
}

/// Tell whether saw only reports a finding.
fn reported_only(finding: &Finding) -> bool {
    finding.remediation == Remediation::Report
}

/// Tell whether a finding is confirmed evidence that saw's removal acts on: confirmed, and not one saw only reports.
pub fn confirmed_for_removal(finding: &Finding) -> bool {
    finding.confidence == Confidence::Confirmed && !reported_only(finding)
}

/// Give the commit a finding names, None when it names none.
fn named_commit(finding: &Finding) -> Option<&str> {
    finding.commit_sha.as_deref().filter(|sha| !sha.is_empty())
}

/// Select the commit-carrying findings `saw fix amend` acts on, each with the confirmed-payload paths among its paths.
pub fn confirmed_commits(findings: &[Finding]) -> Vec<(&Finding, Vec<SurrogateText>)> {
    let confirmed = |finding: &Finding| finding.confidence == Confidence::Confirmed;
    let external: BTreeSet<&SurrogateText> = findings
        .iter()
        .filter(|f| confirmed(f) && !f.advisory_only && named_commit(f).is_none())
        .map(|f| &f.path)
        .collect();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut found = Vec::new();
    for finding in findings {
        let Some(sha) = named_commit(finding) else {
            continue;
        };
        if finding.related_paths.is_empty() || seen.contains(sha) {
            continue;
        }
        let related: BTreeSet<SurrogateText> = finding
            .related_paths
            .iter()
            .map(SurrogateText::from)
            .collect();
        let for_removal = confirmed(finding) && !reported_only(finding);
        let outside: BTreeSet<SurrogateText> = related
            .iter()
            .filter(|path| external.contains(path))
            .cloned()
            .collect();
        if !for_removal && outside.is_empty() {
            continue;
        }
        let own: BTreeSet<SurrogateText> = if reported_only(finding) {
            BTreeSet::new()
        } else if !finding.payload_paths.is_empty() {
            finding.payload_paths.iter().cloned().collect()
        } else if for_removal {
            related.clone()
        } else {
            BTreeSet::new()
        };
        let anchors = own
            .union(&outside)
            .filter(|path| related.contains(*path))
            .cloned()
            .collect();
        seen.insert(sha);
        found.push((finding, anchors));
    }
    found
}

/// Tell whether HEAD's files under a folder are all born at a merge, false when it holds none.
fn entirely_born(repo: &GitRepo<'_>, merge: &str, folder: &SurrogateText) -> Result<bool, Unread> {
    let contents =
        files_under(repo, folder).ok_or_else(|| Unread(folder.with_surrogates_replaced()))?;
    if contents.is_empty() {
        return Ok(false);
    }
    let contents: BTreeSet<SurrogateText> = contents.into_iter().collect();
    Ok(born_at_merge(repo, merge, &contents)? == contents)
}

/// Find the highest folder above an anchor whose files at HEAD are all born at the merge, None when there is none.
pub fn delivery_subtree(
    repo: &GitRepo<'_>,
    merge: &str,
    anchor: &SurrogateText,
) -> Result<Option<SurrogateText>, Unread> {
    let mut folder = folder_of(anchor);
    if folder.code_points().is_empty() || !entirely_born(repo, merge, &folder)? {
        return Ok(None);
    }
    loop {
        let up = folder_of(&folder);
        if !up.code_points().is_empty() && entirely_born(repo, merge, &up)? {
            folder = up;
        } else {
            return Ok(Some(folder));
        }
    }
}

/// Select what a merge's removal takes out of the paths it introduced: each confirmed-payload path and the payload's delivery tree.
pub fn swept_by(
    repo: &GitRepo<'_>,
    merge: &str,
    related: &[SurrogateText],
    anchors: &[SurrogateText],
) -> Result<Vec<SurrogateText>, Unread> {
    let mut trees = BTreeSet::new();
    for anchor in anchors {
        if let Some(tree) = delivery_subtree(repo, merge, anchor)? {
            trees.insert(tree);
        }
    }
    Ok(related
        .iter()
        .filter(|path| anchors.contains(path) || trees.iter().any(|tree| is_within(path, tree)))
        .cloned()
        .collect())
}

/// Work out what removing an evil merge takes out of each commit a confirmed finding names.
pub fn sweep_merges(repo: &GitRepo<'_>, findings: &[Finding]) -> MergeSweeps {
    let mut out = MergeSweeps::default();
    for (finding, anchors) in confirmed_commits(findings) {
        let reported = finding.commit_sha.clone().unwrap_or_default();
        let related: Vec<SurrogateText> = finding
            .related_paths
            .iter()
            .map(SurrogateText::from)
            .collect();
        let sha = commit_named(repo, &reported);
        if sha.is_empty() {
            let named = finding.related_paths.join(", ");
            let shown = if named.is_empty() {
                Some(short(&reported))
                    .filter(|id| !id.is_empty())
                    .unwrap_or_else(|| "?".to_string())
            } else {
                format!("{}: {named}", short(&reported))
            };
            out.failed.push((UNRESOLVED, shown));
            continue;
        }
        let taken = swept_by(repo, &sha, &related, &anchors).and_then(|taken| {
            let born = if taken.is_empty() {
                born_at_merge(repo, &sha, &related.iter().cloned().collect())?
                    .into_iter()
                    .collect()
            } else {
                Vec::new()
            };
            Ok((taken, born))
        });
        match taken {
            Err(Unread(subject)) => out.failed.push((UNREAD, subject)),
            Ok((taken, _)) if !taken.is_empty() => {
                add_each_once(&mut out.swept, &sha, &taken);
                let payloads: Vec<SurrogateText> = taken
                    .iter()
                    .filter(|path| anchors.contains(path))
                    .cloned()
                    .collect();
                add_each_once(&mut out.payload, &sha, &payloads);
            }
            Ok((_, born)) => {
                match out
                    .left_to_ask
                    .iter_mut()
                    .find(|(commit, _)| commit == &sha)
                {
                    Some(held) => held.1 = born,
                    None => out.left_to_ask.push((sha, born)),
                }
            }
        }
    }
    out
}
