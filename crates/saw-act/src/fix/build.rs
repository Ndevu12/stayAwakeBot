//! Builds one repository's fix: its base copied aside, the operator's checkout cleared, the confirmed findings removed or recovered, and each change committed to the fix branch.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use saw_git::Git;
use saw_model::finding::{Confidence, Finding};
use saw_platform::env::Environment;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::recovery::{Recovering, left_for_review, recover};
use super::arrival_questions::Asking;
use super::arrivals_beside::{ArrivalsAt, arrivals_beside};
use super::arrivals_taken_out::{TakingOut, take_out_arrivals};
use super::build_parts::{Applied, BuiltFix, CheckoutSeen, Stopped, removable};
use super::checkout_files::stored_name;
use super::checkout_grade::checkout_of;
use super::dependency_chooser::{DependencyChooser, manifest_changes};
use super::engine_reads::{EngineReads, FolderScan};
use super::opened::OpenedFix;
use super::fix_checkout::FixCheckout;
use super::held::history_holds;
use super::operator_checkout::clean_operator_checkout;
use super::still_stored::still_stored;
use super::submodules_of_the_base::submodules_of_the_base;
use super::verdict::{BaseState, Checkout};
use crate::remediation::changes::{Applying, GitignoreMarkers, is_auto_fixable, plan, remove_residual};
use crate::remediation::git_settings::SettingsTaker;
use crate::remediation::kept_copies::ProvenCopies;
use crate::remediation::installed::{lockfile_stays, remove_lockfiles_of};
use crate::remediation::linked_folders::{ByEveryName, LinkedFolders};
use crate::remediation::oracle::ContentJudge;
use crate::remediation::live::{CheckoutChoices, StoredContent};
use crate::remediation::{LoaderFingerprints, Manual, Suggested, apply_suggested};

/// What a fix is built with: git, scratch folders, the engine's scan, the policy's parts and the operator's answers.
#[derive(Clone, Copy)]
pub struct FixParts<'a> {
    pub git: &'a Git,
    pub scratch: &'a Scratch,
    pub reads: &'a EngineReads<'a>,
    /// Whether written content still confirms a payload: the engine's own scan on a real run.
    pub judge: &'a dyn ContentJudge,
    pub markers: &'a GitignoreMarkers,
    pub fingerprints: &'a LoaderFingerprints,
    pub exclude_dirs: &'a BTreeSet<String>,
    pub keep: &'a [SurrogateText],
    pub max_file_bytes: u64,
    pub environment: &'a Environment,
    pub stamp: &'a str,
    pub settings: &'a SettingsTaker<'a>,
    pub chooser: &'a DependencyChooser,
    /// The operator's answers, none when nobody is asked.
    pub resolver: Option<Asking<'a>>,
    pub proven_copies: ProvenCopies<'a>,
    /// Whether the checkout is a clone of saw's own, with git settings saw wrote.
    pub cloned_by_saw: bool,
}

/// Act on an opened fix from the engine's first scan of its copy: clear the checkout, remove or recover what is confirmed, and commit to the fix branch.
pub fn act_on(parts: &FixParts<'_>, mut opened: OpenedFix<'_>, scan: FolderScan) -> Result<BuiltFix, Stopped> {
    let (repo, base, baseref) = (opened.repo.clone(), opened.base.clone(), opened.baseref.clone());
    let built = build_in(parts, &repo, &mut opened.checkout, &base, &baseref, scan);
    opened.checkout.remove();
    built
}

fn build_in(parts: &FixParts<'_>, repo: &Path, wt: &mut FixCheckout<'_>, base: &str, baseref: &str, scan: FolderScan) -> Result<BuiltFix, Stopped> {
    let (git, folders) = (parts.git, wt.folders().clone());
    let roots: Vec<std::path::PathBuf> = folders.all().map(|folder| folder.dir.clone()).collect();
    let root_of = |path: &SurrogateText| folders.holding(path).dir.clone();
    let display = repo.display().to_string();
    let linked = LinkedFolders::among(&folders.first().dir, wt.stored(), &scan.findings);
    let findings = linked.at_their_files(scan.findings.clone(), parts.judge);
    let judged_on_base = linked.clone().and(&LinkedFolders::behind_findings(&folders.first().dir, &scan.findings));
    let confirmed_base = findings.iter().any(removable);
    let remove_lockfiles = !lockfile_stays(parts.environment);
    let choose = |found: &[Finding]| parts.chooser.choose(found, &root_of, parts.resolver);
    let choices = CheckoutChoices { keep: parts.keep, lockfile_roots: &roots, base_confirmed: confirmed_base, remove_lockfiles, choose_dependencies: Some(&choose) };
    let checkout = clean_operator_checkout(parts, repo, &choices);
    let chosen = parts.chooser.choose(&findings, &root_of, parts.resolver);
    let (state, detail) = checkout_of(&checkout);
    let linked_anywhere = linked.clone().and(&checkout.linked);
    let judge = ByEveryName { judge: parts.judge, linked: &linked_anywhere };
    let stored = StoredContent::new(git, repo, &judge);
    let taken_or_left: Vec<SurrogateText> = checkout.cleared.iter().chain(&detail.still_in).cloned().collect();
    let mut history = history_holds(git, repo, &taken_or_left, baseref, &stored, &wt.branch);
    if !scan.merges_left_unchecked.is_empty() {
        history.merges_left_unchecked = scan.merges_left_unchecked.clone();
    }
    let mut lockfiles: Vec<std::path::PathBuf> = Vec::new();
    let mut applied: Vec<Applied> = Vec::new();
    if confirmed_base && !scan.error_besides_unchecked_merges() {
        lockfiles.extend(checkout.report.as_ref().map(|report| report.removed_lockfiles.clone()).unwrap_or_default());
        if remove_lockfiles {
            lockfiles.extend(folders.all().flat_map(|folder| remove_lockfiles_of(&folder.dir, parts.keep).unwrap_or_default()));
        }
        applied.extend(lockfiles.iter().filter_map(|path| folders.all().find_map(|folder| stored_name(&folder.dir, path))).map(|path| Applied::new("remove", &path, "")));
    }
    let arrivals = arrivals_beside(&ArrivalsAt { git, repo, baseref, fix_branch: &wt.branch, environment: parts.environment, resolver: parts.resolver }, &checkout.cleared, &findings, &stored);
    let mut removed: Vec<SurrogateText> = checkout.cleared.clone();
    for path in lockfiles.iter().map(|path| SurrogateText::from(path.display().to_string())) {
        if !removed.contains(&path) {
            removed.push(path);
        }
    }
    let mut seen = CheckoutSeen { state, detail, history, removed, preserved: Some(checkout.kept.clone()), suspicious: checkout.suspicious.clone(), kept_packages: parts.chooser.kept(), arrivals, left_out: scan.left_out.clone(), ..CheckoutSeen::default() };
    let stopped = |text: &str, seen: &CheckoutSeen| Stopped { state: BaseState::Aborted, text: text.to_string(), base: base.to_string(), checkout: seen.clone() };
    let mut manual_reviews: BTreeMap<SurrogateText, Manual> = BTreeMap::new();
    let mut computed = Vec::new();
    if !scan.error_besides_unchecked_merges() {
        for (folder, findings) in folders.with_their(&findings, |finding| &finding.path) {
            let applying = Applying { root: &folder.dir, rollback: Some(&folder.rollback), gitignore_markers: parts.markers, condemned: None };
            let manifests = manifest_changes(&folder.dir, &findings, &chosen);
            applied.extend(manifests.iter().map(|path| Applied::new("update", path, "removed a known-malicious dependency")));
            let condemned: Vec<Finding> = findings.into_iter().filter(|finding| !judged_on_base.leads_to_an_accepted_file(finding, parts.judge)).collect();
            let done = applying.apply(&plan(&condemned), &mut |_, _| {}).map_err(|_| stopped("ABORTED — could not apply the fix", &seen))?;
            applied.extend(done.iter().map(|change| Applied::new(change.action.name(), &change.path, &change.detail)));
        }
        let chosen_out = seen.arrivals.take_out.clone();
        for (folder, chosen_out) in folders.with_their(&chosen_out, |(path, ..)| path) {
            let (taken_out, not_taken) = take_out_arrivals(&TakingOut { git, repo, tip: wt.tip(), root: &folder.dir }, &chosen_out, &folder.rollback).map_err(|_| stopped("ABORTED — could not apply the fix", &seen))?;
            applied.extend(taken_out);
            seen.arrivals.unread.extend(not_taken);
        }
        let suggested = recover(parts, &Recovering { repo, baseref, folders: &folders }, &findings, &mut applied, &mut manual_reviews);
        let rescan = parts.reads.planned(&wt.planned(), &display);
        if !rescan.error_besides_unchecked_merges() {
            let auto: Vec<Finding> = linked.at_their_files(rescan.confirmed(), parts.judge).into_iter().filter(|finding| is_auto_fixable(finding) && !judged_on_base.leads_to_an_accepted_file(finding, parts.judge)).collect();
            if !auto.is_empty() {
                for (folder, auto) in folders.with_their(&auto, |finding| &finding.path) {
                    let residual = remove_residual(&folder.dir, &auto, &folder.rollback).unwrap_or_default();
                    applied.extend(residual.iter().map(|change| Applied::new(change.action.name(), &change.path, &change.detail)));
                }
            }
        }
        if !applied.is_empty() {
            let lines: Vec<String> = applied.iter().map(|change| format!("- {}: {}", change.action, change.path.with_surrogates_replaced())).collect();
            if !wt.commit(&format!("security: auto-remediate worm indicators\n\n{}", lines.join("\n"))) {
                return Err(stopped("ABORTED — could not commit the fix (git commit failed)", &seen));
            }
        }
        for disp in suggested {
            let folder = folders.holding(&disp.path);
            if apply_suggested(&folder.dir, &disp, &folder.rollback, parts.fingerprints).unwrap_or(false) {
                computed.push(disp);
            } else {
                let text = "A computed payload strip could not be re-proved against the file on disk — review and remove the payload manually.";
                manual_reviews.insert(disp.path.clone(), Manual { path: disp.path.clone(), signature_id: disp.signature_id.clone(), reason: disp.reason.clone(), action: SurrogateText::from(text), line: disp.line });
            }
        }
        if !computed.is_empty() {
            let lines: Vec<String> = computed.iter().map(|disp: &Suggested| format!("- strip-computed: {}", disp.path.with_surrogates_replaced())).collect();
            if !wt.commit(&format!("security: computed payload strip — REVIEW REQUIRED (not git-corroborated)\n\n{}", lines.join("\n"))) {
                return Err(stopped("ABORTED — could not commit the computed strip (git commit failed)", &seen));
            }
        }
    }
    let done = parts.reads.planned(&wt.planned_as_pushed(), &display);
    let residual = linked.at_their_files(done.confirmed(), parts.judge);
    let suspicious: Vec<Finding> = done.findings.iter().filter(|finding| finding.confidence != Confidence::Confirmed).cloned().collect();
    let changed = |path: &SurrogateText| applied.iter().any(|change| change.path == *path) || computed.iter().any(|strip| strip.path == *path);
    let taken_out: Vec<Finding> = scan.suspicious().into_iter().filter(|finding| changed(linked.file_behind(&finding.path))).collect();
    seen.told_apart_from_the_base(&suspicious, &taken_out, !done.error_besides_unchecked_merges());
    let mut manual: Vec<Manual> = left_for_review(parts, repo, baseref, &residual, &findings, &mut manual_reviews).into_iter().map(|entry| naming_its_links(entry, &linked)).collect();
    let only_in_checkout = checkout.linked.clone().and(&checkout.confirmed_behind_links).only(|file, name| !judged_on_base.gives(file, name) && !changed(name));
    let mut still_stored = still_stored(wt, base, &only_in_checkout, parts.judge);
    still_stored.retain(|entry| !residual.iter().any(|finding| finding.path == entry.path));
    let submodules = submodules_of_the_base(parts, repo, base, wt, &done.confirmed());
    still_stored.retain(|entry| !submodules.infected.iter().any(|told| told.path == entry.path));
    let nothing_seen_on_base = applied.is_empty() && computed.is_empty() && residual.is_empty() && suspicious.is_empty() && submodules.infected.is_empty();
    if nothing_seen_on_base && (scan.error_besides_unchecked_merges() || done.error_besides_unchecked_merges() || submodules.unread) {
        return Err(stopped("ABORTED — scan did not finish", &seen));
    }
    if nothing_seen_on_base && still_stored.is_empty() {
        let text = if !seen.left_out.is_empty() {
            format!("'{base}' has no confirmed finding in the folders scanned")
        } else if seen.arrivals.undecided() {
            format!("'{base}' has no confirmed finding left")
        } else if seen.state == Checkout::Clean && seen.detail.suspicious.count == 0 {
            format!("'{base}' already clean — nothing to fix")
        } else {
            format!("'{base}' is clean")
        };
        let text = submodules.how_to_fix_the_rest("its submodule(s)", base).map_or(text.clone(), |rest| format!("{text}. {rest}"));
        return Err(Stopped { state: BaseState::NothingToFix, text, base: base.to_string(), checkout: seen });
    }
    manual.extend(still_stored);
    seen.detail.notes.extend(submodules.how_to_fix_the_rest(&format!("the submodule(s) of '{base}'"), base));
    manual.extend(submodules.infected);
    Ok(BuiltFix { base: base.to_string(), branch: wt.branch.clone(), applied, computed, suspicious, findings, advisories: scan.advisories.clone(), manual, signed: wt.signed, checkout: seen })
}

/// Add to a review entry the names a tool opens its file by through a link.
fn naming_its_links(entry: Manual, linked: &LinkedFolders) -> Manual {
    let Some(opened_as) = linked.opened_as(&entry.path) else { return entry };
    let action = SurrogateText::surrounded("", &entry.action, &format!(" The file is {opened_as}, through a link."));
    Manual { action, ..entry }
}
