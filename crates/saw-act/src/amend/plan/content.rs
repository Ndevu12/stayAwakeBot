//! The confirmed findings a rewrite repairs in place, the files it removes whole, and the ones left to the operator.

use std::collections::{BTreeMap, BTreeSet};

use saw_git::history::GitRepo;
use saw_model::finding::{Confidence, Finding};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::Repair;
use crate::amend::history::{LinkedFiles, Placing, code_loader_repair, naming_unread, repair_checks, stored_text};
use crate::remediation::changes::{ChangeAction, repair_for};
use crate::remediation::delivery::{confirmed_commits, confirmed_for_removal};
use crate::remediation::footprint::foreign_path;
use crate::remediation::oracle::ContentJudge;

/// A confirmed finding repaired in place, with its repair and the cleaned HEAD text.
pub struct ContentTarget<'a> {
    pub finding: Finding,
    /// The stored file the finding's name leads to.
    pub file: SurrogateText,
    pub repair: Repair<'a>,
    pub cleaned: String,
}

fn confirmed_file(finding: &Finding) -> bool {
    finding.confidence == Confidence::Confirmed && !finding.advisory_only
}

/// Pair each finding with every stored file its name leads to.
pub(super) fn with_their_files<'f>(findings: impl Iterator<Item = &'f Finding>, linked: &'f LinkedFiles) -> impl Iterator<Item = (&'f Finding, &'f SurrogateText)> {
    findings.flat_map(|finding| linked.files_or_itself(&finding.path).into_iter().map(move |file| (finding, file)))
}

fn names_a_commit(finding: &Finding) -> bool {
    finding.commit_sha.as_deref().is_some_and(|sha| !sha.is_empty())
}

/// The confirmed file findings repaired in place, one per path where the repair clears the footprint at HEAD.
pub fn content_targets<'a>(objects: &GitRepo<'_>, findings: &[Finding], linked: &LinkedFiles, placing: &Placing<'a>, unread: &mut Vec<String>) -> Vec<ContentTarget<'a>> {
    let mut out: Vec<ContentTarget<'a>> = Vec::new();
    let mut seen: BTreeSet<SurrogateText> = BTreeSet::new();
    for (finding, path) in with_their_files(findings.iter().filter(|finding| confirmed_file(finding)), linked) {
        if path.as_replaced_str().is_empty() || seen.contains(path) || names_a_commit(finding) || placing.judge.is_accepted_at_its_file(finding, path) {
            continue;
        }
        let repair = repair_checks(finding, placing);
        let (Some(carries), Some(corrector)) = (&repair.carries, &repair.corrector) else { continue };
        let Some(head) = naming_unread(unread, || stored_text(objects, "HEAD", path)) else { continue };
        if !carries(&head) {
            continue;
        }
        let Some(cleaned) = corrector(&head).filter(|cleaned| !carries(cleaned)) else { continue };
        seen.insert(path.clone());
        out.push(ContentTarget { finding: finding.clone(), file: path.clone(), repair, cleaned });
    }
    out
}

/// The paths of confirmed commit findings a code-loader repair clears on the flagged commit's own blob,
/// leaving nothing the judge confirms, skipping the paths in `already`.
pub fn predates_content_targets<'a>(objects: &GitRepo<'_>, findings: &[Finding], placing: &Placing<'a>, already: &BTreeSet<SurrogateText>, unread: &mut Vec<String>) -> Vec<(SurrogateText, Repair<'a>)> {
    let mut out: Vec<(SurrogateText, Repair<'a>)> = Vec::new();
    let mut seen: BTreeSet<SurrogateText> = BTreeSet::new();
    for (finding, anchors) in confirmed_commits(findings) {
        let Some(sha) = finding.commit_sha.as_deref().filter(|sha| !sha.is_empty()) else { continue };
        for path in anchors {
            if path.as_replaced_str().is_empty() || already.contains(&path) || seen.contains(&path) {
                continue;
            }
            let shown = path.with_surrogates_replaced();
            let repair = code_loader_repair(&shown, placing.signatures);
            let (Some(carries), Some(corrector)) = (&repair.carries, &repair.corrector) else { continue };
            let Some(blob) = naming_unread(unread, || stored_text(objects, sha, &path)) else { continue };
            if !carries(&blob) {
                continue;
            }
            let Some(cleaned) = corrector(&blob).filter(|cleaned| !carries(cleaned)) else { continue };
            if placing.judge.confirms(cleaned.as_bytes(), &shown, false).is_some() {
                continue;
            }
            seen.insert(path.clone());
            out.push((path, repair));
        }
    }
    out
}

/// The paths of confirmed files removed whole: wholly foreign files, and files the working-tree fix removes.
pub fn foreign_targets(findings: &[Finding], linked: &LinkedFiles, judge: &dyn ContentJudge) -> Vec<SurrogateText> {
    let mut out: Vec<SurrogateText> = Vec::new();
    let taken_whole = |finding: &&Finding| confirmed_file(finding) && (foreign_path(finding).is_some() || repair_for(finding).is_some_and(|change| change.action == ChangeAction::Remove));
    for (finding, path) in with_their_files(findings.iter().filter(taken_whole), linked) {
        if !judge.is_accepted_at_its_file(finding, path) && !path.as_replaced_str().is_empty() && !out.contains(path) {
            out.push(path.clone());
        }
    }
    out
}

/// The paths of confirmed findings this rewrite neither reverts, excises from the cleaned HEAD, nor removes whole: files the operator recovers by hand.
pub fn unhandled_confirmed(findings: &[Finding], linked: &LinkedFiles, placing: &Placing<'_>, revert_paths: &BTreeSet<SurrogateText>, cleaned_head: &BTreeMap<SurrogateText, String>, remove_paths: &BTreeSet<SurrogateText>) -> Vec<SurrogateText> {
    let mut paths: Vec<SurrogateText> = Vec::new();
    for (finding, path) in with_their_files(findings.iter(), linked) {
        if !confirmed_for_removal(finding) || finding.advisory_only {
            continue;
        }
        if names_a_commit(finding) && !finding.related_paths.is_empty() {
            continue;
        }
        if revert_paths.contains(path) || remove_paths.contains(path) {
            continue;
        }
        let carries = repair_checks(finding, placing).carries;
        if let (Some(carries), Some(cleaned)) = (carries, cleaned_head.get(path)) {
            if !carries(cleaned) {
                continue;
            }
        }
        if !path.as_replaced_str().is_empty() && !paths.contains(path) {
            paths.push(path.clone());
        }
    }
    paths
}
