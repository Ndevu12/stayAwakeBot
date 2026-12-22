//! Builds one repository's fix: its base copied aside, the operator's checkout cleared, the confirmed findings removed or recovered, and each change committed to the fix branch.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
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
use super::checkout_grade::checkout_of;
use super::dependency_chooser::{DependencyChooser, manifest_changes};
use super::engine_reads::{EngineReads, FolderScan};
use super::opened::OpenedFix;
use super::fix_checkout::FixCheckout;
use super::held::history_holds;
use super::verdict::BaseState;
use crate::remediation::changes::{ROLLBACK_DIR, Applying, GitignoreMarkers, is_auto_fixable, plan, remove_residual};
use crate::remediation::git_settings::{SettingsRemoval, SettingsTaker};
use crate::remediation::kept_copies::{ProvenCopies, remove_fixed};
use crate::remediation::installed::{lockfile_stays, remove_lockfiles_of};
use crate::remediation::oracle::ContentJudge;
use crate::remediation::live::{CheckoutChoices, LiveCheckout, StoredContent, clean_checkout};
use crate::remediation::preserve::Checkout as LiveRepo;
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
}

/// Act on an opened fix from the engine's first scan of its copy: clear the checkout, remove or recover what is confirmed, and commit to the fix branch.
pub fn act_on(parts: &FixParts<'_>, mut opened: OpenedFix<'_>, scan: FolderScan) -> Result<BuiltFix, Stopped> {
    let (repo, base, baseref) = (opened.repo.clone(), opened.base.clone(), opened.baseref.clone());
    let built = build_in(parts, &repo, &mut opened.checkout, &base, &baseref, scan);
    opened.checkout.remove();
    built
}

fn build_in(parts: &FixParts<'_>, repo: &Path, wt: &mut FixCheckout<'_>, base: &str, baseref: &str, scan: FolderScan) -> Result<BuiltFix, Stopped> {
    let (git, root) = (parts.git, wt.dir.clone());
    let display = repo.display().to_string();
    let findings = scan.findings.clone();
    let rollback = parts.scratch.new_dir("rollback", None).map_err(|_| Stopped::new(BaseState::Aborted, "could not create worktree", base))?;
    let confirmed_base = findings.iter().any(removable);
    let remove_lockfiles = !lockfile_stays(parts.environment);
    let take_settings = |found: &[Finding]| parts.settings.take_out_payload_settings(repo, found).unwrap_or_else(|_| SettingsRemoval::default());
    let choose = |found: &[Finding]| parts.chooser.choose(found, &root, parts.resolver);
    let live = LiveCheckout {
        checkout: LiveRepo { git, repo, scratch: parts.scratch },
        scan: parts.reads,
        judge: parts.judge,
        markers: parts.markers,
        exclude_dirs: parts.exclude_dirs,
        max_file_bytes: parts.max_file_bytes,
        take_settings: &take_settings,
        remove_kept_copies: &|| remove_fixed(repo, parts.proven_copies),
        stamp: parts.stamp,
    };
    let choices = CheckoutChoices { keep: parts.keep, lockfile_root: Some(&root), base_confirmed: confirmed_base, remove_lockfiles, choose_dependencies: Some(&choose) };
    let checkout = clean_checkout(&live, &choices).unwrap_or_default();
    let chosen = parts.chooser.choose(&findings, &root, parts.resolver);
    let (state, detail) = checkout_of(&checkout);
    let stored = StoredContent::new(git, repo, parts.judge);
    let mut history = history_holds(git, repo, &checkout.cleared, baseref, &stored, &wt.branch);
    if !scan.merges_left_unchecked.is_empty() {
        history.merges_left_unchecked = scan.merges_left_unchecked.clone();
    }
    let mut lockfiles: Vec<std::path::PathBuf> = Vec::new();
    let mut applied: Vec<Applied> = Vec::new();
    if confirmed_base && !scan.error_besides_unchecked_merges() {
        lockfiles.extend(checkout.report.as_ref().map(|report| report.removed_lockfiles.clone()).unwrap_or_default());
        if remove_lockfiles {
            lockfiles.extend(remove_lockfiles_of(&root, parts.keep).unwrap_or_default());
        }
        applied.extend(lockfiles.iter().filter_map(|path| relative(&root, path)).map(|path| Applied::new("remove", &path, "")));
    }
    let arrivals = arrivals_beside(&ArrivalsAt { git, repo, baseref, fix_branch: &wt.branch, environment: parts.environment, resolver: parts.resolver }, &checkout.cleared, &findings, &stored);
    let mut removed: Vec<SurrogateText> = checkout.cleared.clone();
    for path in lockfiles.iter().map(|path| SurrogateText::from(path.display().to_string())) {
        if !removed.contains(&path) {
            removed.push(path);
        }
    }
    let mut seen = CheckoutSeen { state, detail, history, removed, preserved: Some(checkout.kept.clone()), kept_packages: parts.chooser.kept(), arrivals, ..CheckoutSeen::default() };
    let stopped = |text: &str, seen: &CheckoutSeen| Stopped { state: BaseState::Aborted, text: text.to_string(), base: base.to_string(), checkout: seen.clone() };
    let mut manual_reviews: BTreeMap<SurrogateText, Manual> = BTreeMap::new();
    let mut computed = Vec::new();
    if !scan.error_besides_unchecked_merges() {
        let applying = Applying { root: &root, rollback: Some(&rollback), gitignore_markers: parts.markers, condemned: None };
        let manifests = manifest_changes(&root, &findings, &chosen);
        applied.extend(manifests.iter().map(|path| Applied::new("update", path, "removed a known-malicious dependency")));
        let done = applying.apply(&plan(&findings), &mut |_, _| {}).map_err(|_| stopped("ABORTED — could not apply the fix", &seen))?;
        applied.extend(done.iter().map(|change| Applied::new(change.action.name(), &change.path, &change.detail)));
        let (taken_out, not_taken) = take_out_arrivals(&TakingOut { git, repo, tip: wt.tip(), root: &root }, &seen.arrivals.take_out, &rollback).map_err(|_| stopped("ABORTED — could not apply the fix", &seen))?;
        applied.extend(taken_out);
        seen.arrivals.unread.extend(not_taken);
        let suggested = recover(parts, &Recovering { repo, baseref, root: &root, rollback: &rollback }, &findings, &mut applied, &mut manual_reviews);
        let rescan = parts.reads.planned(&wt.planned(), &display);
        if !rescan.error_besides_unchecked_merges() {
            let auto: Vec<Finding> = rescan.confirmed().into_iter().filter(is_auto_fixable).collect();
            if !auto.is_empty() {
                let residual = remove_residual(&root, &auto, &rollback).unwrap_or_default();
                applied.extend(residual.iter().map(|change| Applied::new(change.action.name(), &change.path, &change.detail)));
            }
        }
        let _ = fs::remove_dir_all(root.join(ROLLBACK_DIR));
        if !applied.is_empty() {
            let lines: Vec<String> = applied.iter().map(|change| format!("- {}: {}", change.action, change.path.with_surrogates_replaced())).collect();
            if !wt.commit(&format!("security: auto-remediate worm indicators\n\n{}", lines.join("\n"))) {
                return Err(stopped("ABORTED — could not commit the fix (git commit failed)", &seen));
            }
        }
        for disp in suggested {
            if apply_suggested(&root, &disp, &rollback, parts.fingerprints).unwrap_or(false) {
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
    let residual = done.confirmed();
    let suspicious: Vec<Finding> = done.findings.iter().filter(|finding| finding.confidence != Confidence::Confirmed).cloned().collect();
    let manual = left_for_review(parts, repo, baseref, &residual, &findings, &mut manual_reviews);
    if applied.is_empty() && computed.is_empty() && residual.is_empty() && suspicious.is_empty() {
        if scan.error_besides_unchecked_merges() || done.error_besides_unchecked_merges() {
            return Err(stopped("ABORTED — scan did not finish", &seen));
        }
        let text = if seen.arrivals.undecided() {
            format!("'{base}' has no confirmed finding left")
        } else if seen.state == super::verdict::Checkout::Clean {
            format!("'{base}' already clean — nothing to fix")
        } else {
            format!("'{base}' is clean")
        };
        return Err(Stopped { state: BaseState::NothingToFix, text, base: base.to_string(), checkout: seen });
    }
    Ok(BuiltFix { base: base.to_string(), branch: wt.branch.clone(), applied, computed, suspicious, findings, advisories: scan.advisories.clone(), manual, signed: wt.signed, checkout: seen })
}

fn relative(root: &Path, path: &Path) -> Option<SurrogateText> {
    path.strip_prefix(root).ok().map(|rel| SurrogateText::from(rel.to_string_lossy().replace('\\', "/")))
}
