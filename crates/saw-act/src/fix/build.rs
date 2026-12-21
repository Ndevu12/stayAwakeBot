//! Builds one repository's fix: its base copied aside, the operator's checkout cleared, the confirmed findings removed or recovered, and each change committed to the fix branch.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use saw_git::Git;
use saw_git::history::GitRepo;
use saw_git::history::deliveries::{commit_named, is_ancestor};
use saw_git::naming::SIBLING_LIMIT;
use saw_model::finding::{Confidence, Finding};
use saw_platform::env::Environment;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::base_history::BaseHistory;
use super::branches::choose_fix_branch;
use super::build_parts::{Applied, BuiltFix, CheckoutSeen, Stopped, manual_for, removable};
use super::checkout_grade::checkout_of;
use super::dependency_chooser::{DependencyChooser, manifest_changes};
use super::engine_reads::EngineReads;
use super::fix_checkout::{FixCheckout, ROLLBACK_DIR, default_branch, ref_exists};
use super::held::history_holds;
use super::verdict::BaseState;
use crate::remediation::changes::{Applying, GitignoreMarkers, is_auto_fixable, plan, remove_residual};
use crate::remediation::git_settings::{SettingsRemoval, SettingsTaker};
use crate::remediation::installed::{lockfile_stays, remove_lockfiles_of};
use crate::remediation::live::{CheckoutChoices, LiveCheckout, StoredContent, clean_checkout};
use crate::remediation::preserve::Checkout as LiveRepo;
use crate::remediation::{LoaderFingerprints, Manual, Remedy, Suggested, apply_recovery, apply_suggested, classify_recovery, has_concealment_seam};

/// What a fix is built with: git, scratch folders, the engine's scan and the policy's parts.
pub struct FixParts<'a> {
    pub git: &'a Git,
    pub scratch: &'a Scratch,
    pub reads: &'a EngineReads<'a>,
    pub markers: &'a GitignoreMarkers,
    pub fingerprints: &'a LoaderFingerprints,
    pub exclude_dirs: &'a BTreeSet<String>,
    pub keep: &'a [String],
    pub max_file_bytes: u64,
    pub environment: &'a Environment,
    pub stamp: &'a str,
    pub settings: &'a SettingsTaker<'a>,
    pub chooser: &'a DependencyChooser<'a>,
}

/// Build the fix for one repository on a base, the default when none is named.
pub fn build_fix(parts: &FixParts<'_>, repo: &Path, base: Option<&str>) -> Result<BuiltFix, Stopped> {
    let git = parts.git;
    let base = base.map_or_else(|| default_branch(git, repo), str::to_string);
    let origin_base = format!("origin/{base}");
    let baseref = if ref_exists(git, repo, &origin_base) { origin_base } else { base.clone() };
    if !ref_exists(git, repo, &baseref) {
        return Err(Stopped::new(BaseState::Aborted, "no default branch to build a fix from — skipped", &base));
    }
    let objects = GitRepo::new(repo, git, None);
    let forward = |name: &str| is_ancestor(&objects, &commit_named(&objects, &format!("origin/{name}")), &commit_named(&objects, &baseref)) == Some(true);
    let branch = choose_fix_branch(&base, &mut |name| ref_exists(git, repo, &format!("origin/{name}")), &mut |name| forward(name), SIBLING_LIMIT);
    let Some(mut wt) = FixCheckout::open(git, parts.scratch, repo, &branch, &baseref) else {
        return Err(Stopped::new(BaseState::Aborted, "could not create worktree", &base));
    };
    let built = build_in(parts, repo, &mut wt, &base, &baseref);
    wt.remove();
    built
}

fn build_in(parts: &FixParts<'_>, repo: &Path, wt: &mut FixCheckout<'_>, base: &str, baseref: &str) -> Result<BuiltFix, Stopped> {
    let (git, root) = (parts.git, wt.dir.clone());
    let display = repo.display().to_string();
    let scan = parts.reads.folder(&root, &display);
    let findings = scan.findings.clone();
    let rollback = parts.scratch.new_dir("rollback", None).map_err(|_| Stopped::new(BaseState::Aborted, "could not create worktree", base))?;
    let confirmed_base = findings.iter().any(removable);
    let remove_lockfiles = !lockfile_stays(parts.environment);
    let take_settings = |found: &[Finding]| parts.settings.take_out_payload_settings(repo, found).unwrap_or_else(|_| SettingsRemoval::default());
    let choose = |found: &[Finding]| parts.chooser.choose(found);
    let live = LiveCheckout {
        checkout: LiveRepo { git, repo, scratch: parts.scratch },
        scan: parts.reads,
        judge: parts.reads,
        markers: parts.markers,
        exclude_dirs: parts.exclude_dirs,
        max_file_bytes: parts.max_file_bytes,
        take_settings: &take_settings,
        remove_kept_copies: &|| (Vec::new(), Vec::new()),
        stamp: parts.stamp,
    };
    let choices = CheckoutChoices { keep: parts.keep, lockfile_root: Some(&root), base_confirmed: confirmed_base, remove_lockfiles, choose_dependencies: Some(&choose) };
    let checkout = clean_checkout(&live, &choices).unwrap_or_default();
    let chosen = parts.chooser.choose(&findings);
    let (state, detail) = checkout_of(&checkout);
    let stored = StoredContent::new(git, repo, parts.reads);
    let mut history = history_holds(git, repo, &checkout.cleared, baseref, &stored, &wt.branch);
    if !scan.merges_left_unchecked.is_empty() {
        history.merges_left_unchecked = scan.merges_left_unchecked.clone();
    }
    let mut lockfiles: Vec<SurrogateText> = checkout.report.as_ref().map(|report| report.removed_lockfiles.iter().filter_map(|path| relative(&root, path)).collect()).unwrap_or_default();
    let mut applied: Vec<Applied> = Vec::new();
    if confirmed_base && !scan.error_besides_unchecked_merges() {
        if remove_lockfiles {
            let removed = remove_lockfiles_of(&root, parts.keep).unwrap_or_default();
            lockfiles.extend(removed.iter().filter_map(|path| relative(&root, path)));
        }
        applied.extend(lockfiles.iter().map(|path| Applied::new("remove", path, "")));
    }
    let mut removed: Vec<SurrogateText> = checkout.cleared.clone();
    for path in &lockfiles {
        if !removed.contains(path) {
            removed.push(path.clone());
        }
    }
    let seen = CheckoutSeen { state, detail, history, removed, preserved: Some(checkout.kept.clone()), kept_packages: parts.chooser.kept(), ..CheckoutSeen::default() };
    let stopped = |text: &str| Stopped { state: BaseState::Aborted, text: text.to_string(), base: base.to_string(), checkout: seen.clone() };
    let mut manual_reviews: BTreeMap<SurrogateText, Manual> = BTreeMap::new();
    let mut computed = Vec::new();
    if !scan.error_besides_unchecked_merges() {
        let applying = Applying { root: &root, rollback: Some(&rollback), gitignore_markers: parts.markers, condemned: None };
        let manifests = manifest_changes(&root, &findings, &chosen);
        applied.extend(manifests.iter().map(|path| Applied::new("update", &SurrogateText::from(path.as_str()), "removed a known-malicious dependency")));
        let done = applying.apply(&plan(&findings), &mut |_, _| {}).map_err(|_| stopped("ABORTED — could not apply the fix"))?;
        applied.extend(done.iter().map(|change| Applied::new(change.action.name(), &change.path, &change.detail)));
        let suggested = recover(parts, repo, baseref, &root, &rollback, &findings, &mut applied, &mut manual_reviews);
        let rescan = parts.reads.folder(&root, &display);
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
                return Err(stopped("ABORTED — could not commit the fix (git commit failed)"));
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
                return Err(stopped("ABORTED — could not commit the computed strip (git commit failed)"));
            }
        }
    }
    let done = parts.reads.folder(&root, &display);
    let residual = done.confirmed();
    let suspicious: Vec<Finding> = done.findings.iter().filter(|finding| finding.confidence != Confidence::Confirmed).cloned().collect();
    let mut manual: Vec<Manual> = Vec::new();
    let places: BTreeSet<SurrogateText> = residual.iter().map(|finding| finding.path.clone()).collect();
    for place in places {
        let Some(first) = residual.iter().find(|finding| finding.path == place) else { continue };
        manual.push(manual_reviews.remove(&place).unwrap_or_else(|| manual_for(first)));
    }
    if applied.is_empty() && computed.is_empty() && residual.is_empty() && suspicious.is_empty() {
        if scan.error_besides_unchecked_merges() || done.error_besides_unchecked_merges() {
            return Err(stopped("ABORTED — scan did not finish"));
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

/// Recover each code-loader file a clean version in history proves, giving the computed strips left to try.
fn recover(parts: &FixParts<'_>, repo: &Path, baseref: &str, root: &Path, rollback: &Path, findings: &[Finding], applied: &mut Vec<Applied>, manual: &mut BTreeMap<SurrogateText, Manual>) -> Vec<Suggested> {
    let objects = GitRepo::new(repo, parts.git, None);
    let base = commit_named(&objects, baseref);
    let history = BaseHistory { repo: &objects, base: &base };
    let corroborated = |finding: &Finding| finding.category == "code-loader" && finding.confidence == Confidence::Confirmed;
    let mut ordered: Vec<&Finding> = findings.iter().collect();
    ordered.sort_by_key(|finding| if corroborated(finding) { 0 } else { 1 });
    let (mut seen, mut suggested) = (BTreeSet::new(), Vec::new());
    for finding in ordered {
        if seen.contains(&finding.path) {
            continue;
        }
        let strong = corroborated(finding);
        if !strong {
            if finding.confidence != Confidence::Heuristic {
                continue;
            }
            let text = fs::read(root.join(finding.path.with_surrogates_replaced())).map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
            let Ok(text) = text else { continue };
            if !has_concealment_seam(&text, &finding.path.with_surrogates_replaced(), parts.fingerprints).unwrap_or(false) {
                continue;
            }
        }
        match classify_recovery(root, &history, finding, parts.fingerprints, None) {
            Ok(Remedy::Recovery(recovery)) if apply_recovery(root, &recovery, rollback, parts.fingerprints).unwrap_or(false) => {
                seen.insert(finding.path.clone());
                applied.push(Applied::new("recover", &recovery.path, &recovery.label));
            }
            Ok(Remedy::Suggested(disp)) if strong => {
                seen.insert(finding.path.clone());
                suggested.push(disp);
            }
            Ok(Remedy::Manual(disp)) if strong => {
                manual.insert(disp.path.clone(), disp);
            }
            _ => {}
        }
    }
    suggested
}

fn relative(root: &Path, path: &Path) -> Option<SurrogateText> {
    path.strip_prefix(root).ok().map(|rel| SurrogateText::from(rel.to_string_lossy().replace('\\', "/")))
}
