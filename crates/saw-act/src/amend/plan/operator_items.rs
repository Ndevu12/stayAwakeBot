//! The findings put to the operator: confirmed payloads saw could not repair, files a merge injected,
//! and heuristic findings.

use std::collections::BTreeSet;

use saw_git::history::GitRepo;
use saw_model::finding::{Confidence, Finding};
use saw_model::fix_report::questions::UncertainItem;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::{PlanRepo, Survives, clean_ancestor, short};
use crate::amend::history::{LinkedFiles, naming_unread, stored_entry};
use crate::remediation::delivery::Origin;

/// One item per confirmed payload saw could not repair on its own that HEAD holds, offered for removal,
/// restore of the nearest clean version when `survives` is given and finds one, or replacement.
pub fn unhandled_items(repo: &PlanRepo<'_>, findings: &[Finding], linked: &LinkedFiles, unhandled: &BTreeSet<SurrogateText>, survives: Option<Survives<'_>>, unread: &mut Vec<String>) -> Vec<UncertainItem> {
    let objects = repo.objects;
    let mut out = Vec::new();
    let mut seen: BTreeSet<SurrogateText> = BTreeSet::new();
    for finding in findings {
        let path = linked.file_behind(&finding.path);
        if !unhandled.contains(path) || seen.contains(path) {
            continue;
        }
        let item = naming_unread(unread, || {
            let Some(entry) = stored_entry(objects, "HEAD", path)? else { return Ok(None) };
            seen.insert(path.clone());
            let restorable = match survives {
                Some(survives) => clean_ancestor(repo, path, survives)?,
                None => None,
            };
            Ok(Some(UncertainItem {
                path: path.with_surrogates_replaced(),
                category: finding.category.clone(),
                signature_id: finding.signature_id.clone(),
                description: finding.description.clone(),
                preview: objects.blob_bytes(&entry.oid).unwrap_or_default(),
                confirmed: true,
                keep_content: true,
                restore_candidate: restorable.as_ref().map(|found| (found.entry.mode.clone(), found.entry.oid.clone())),
                restore_source: restorable.as_ref().map(|found| found.short.clone()).unwrap_or_default(),
                restore_commit: restorable.map(|found| found.commit).unwrap_or_default(),
                ..UncertainItem::default()
            }))
        });
        out.extend(item.flatten());
    }
    out
}

/// One item per file a merge injected that `treeish` holds, offered for removal.
pub fn path_items(objects: &GitRepo<'_>, paths: &[SurrogateText], treeish: &str, introduced_by: &str, unread: &mut Vec<String>, commit: &str) -> Vec<UncertainItem> {
    let mut out = Vec::new();
    for path in paths {
        let Some(Some(entry)) = naming_unread(unread, || stored_entry(objects, treeish, path)) else { continue };
        out.push(UncertainItem {
            path: path.with_surrogates_replaced(),
            category: "evil-merge".into(),
            description: "injected by a merge saw could not model".into(),
            preview: objects.blob_bytes(&entry.oid).unwrap_or_default(),
            introduced_by: introduced_by.into(),
            confirmed: true,
            commit: commit.into(),
            ..UncertainItem::default()
        });
    }
    out
}

/// One item per heuristic file finding HEAD holds that no confirmed step owns, with the delivery that added its file.
pub fn uncertain_items(objects: &GitRepo<'_>, findings: &[Finding], taken: &BTreeSet<SurrogateText>, origin: &dyn Fn(&SurrogateText) -> Origin, unread: &mut Vec<String>) -> Vec<UncertainItem> {
    let mut out = Vec::new();
    let mut seen: BTreeSet<SurrogateText> = BTreeSet::new();
    for finding in findings {
        if finding.confidence != Confidence::Heuristic || finding.advisory_only {
            continue;
        }
        let path = &finding.path;
        if path.as_replaced_str().is_empty() || taken.contains(path) || seen.contains(path) || finding.commit_sha.as_deref().is_some_and(|sha| !sha.is_empty()) {
            continue;
        }
        let Some(Some(entry)) = naming_unread(unread, || stored_entry(objects, "HEAD", path)) else { continue };
        seen.insert(path.clone());
        let came = origin(path);
        out.push(UncertainItem {
            path: path.with_surrogates_replaced(),
            category: finding.category.clone(),
            signature_id: finding.signature_id.clone(),
            description: finding.description.clone(),
            preview: objects.blob_bytes(&entry.oid).unwrap_or_default(),
            introduced_by: short(&came.commit).to_string(),
            commit: came.commit.clone(),
            arrived_with_removed: came.payloads.iter().map(SurrogateText::with_surrogates_replaced).collect(),
            origin_unread: came.unread,
            ..UncertainItem::default()
        });
    }
    out
}
