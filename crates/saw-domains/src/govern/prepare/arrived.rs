//! Judges what a command that left an operation in progress brings: carried into the folder by
//! `saw govern apply`, held, or left out of the folder with the reason.

use std::collections::BTreeSet;
use std::path::Path;

use saw_git::governed::{FileChange, Replayed};
use saw_git::governed::in_progress::{Arrived, UNCARRIED};
use saw_git::governed::runs_from_the_folder::{Landing, hook_files, own_settings_files, top_of};
use saw_git::governed::written::{BlobCopies, changes_between, copy_out_as_written};
use saw_model::documents::govern::{Decision, GovernField, LeaveUnchangedDecision};

use super::super::held::{HELD_VERDICTS, absolute, decision as held_decision, next_steps};
use super::answers::{Answer, CLEAN, INCOMPLETE, said, unchecked};
use super::arrived_state::{Checked, cannot_carry, capitalised, what_is_left, write_arrived_state};
use super::judge::{changes_your_settings, verdict_text};
use super::lockfiles_after::{Update, removed_between};
use super::scan::OutOfTime;
use super::Checking;

const NOT_APPLIED: &str = "the update was not applied; the open folder is unchanged";

/// What the scan of an arrived update found.
struct Scanned {
    fields: Vec<GovernField>,
    code: u8,
    verdict: String,
    findings: Vec<saw_model::finding::Finding>,
    already_there: Vec<saw_model::finding::Finding>,
    landing: BlobCopies,
}

/// Scan what a command that left an operation in progress brings and answer the way a carried
/// stop is answered.
pub fn judge_arrived(checking: &Checking<'_>, result: &Replayed, arrived: Result<Arrived, String>) -> Answer {
    let (repo, status) = (checking.repo, checking.status);
    let mut arrived = match arrived {
        Ok(arrived) => arrived,
        Err(why) => return unchecked(status, repo, &why, None),
    };
    status.write(Path::new(repo), "checking", None, &[], Some("scanning what arrived"));
    let scanned = match scan(checking, result, &arrived) {
        Ok(scanned) => scanned,
        Err(reason) => return unchecked(status, repo, &reason, None),
    };
    let Scanned { mut fields, code, verdict, findings, already_there, landing } = scanned;
    let scanned_clean = code == CLEAN && (verdict == "clean" || verdict == "residue");
    if arrived.mode == UNCARRIED || (arrived.stopped.is_some() && code == INCOMPLETE) {
        if arrived.left_out.is_empty() {
            arrived.left_out = cannot_carry(arrived.stopped.as_ref()).into();
        }
        arrived.mode = UNCARRIED.into();
        arrived.stopped = None;
        return checked_and_left_out(checking, &arrived, fields, code, &verdict, &findings, &already_there, scanned_clean);
    }
    let brought = changes_brought(checking, &arrived).and_then(|changes| Landing::of(checking.git, Path::new(repo), &arrived.root, &changes));
    let hooks = brought.as_ref().and_then(|brought| hook_files(checking.git, Path::new(repo), brought));
    let settings = brought.as_ref().and_then(|brought| own_settings_files(checking.git, Path::new(repo), brought));
    let changes_hooks = scanned_clean && hooks.as_ref().is_none_or(|hooks| !hooks.is_empty());
    let changes_settings = scanned_clean && settings.as_ref().is_none_or(|settings| !settings.is_empty());
    let asks = changes_hooks || changes_settings;
    let releasable = scanned_clean && !asks;
    if releasable {
        status.write(Path::new(repo), "checking", Some(&verdict), &[], Some("checked; ready to apply"));
    } else {
        status.write(Path::new(repo), "held", Some(&verdict), &[NOT_APPLIED.into()], None);
    }
    let state_id = checking.state_id();
    let written = landing.digests.iter().map(|(path, digest)| (path.clone(), digest.clone())).collect();
    let checked = Checked { releasable, verdict: Some(&verdict), written, asks };
    if write_arrived_state(checking.into, &arrived, &state_id, &checked).is_none() {
        return unchecked(status, repo, "the check could not finish", None);
    }
    fields.push(GovernField::StateId(state_id));
    if !already_there.is_empty() {
        fields.push(GovernField::PreExisting(already_there.clone()));
    }
    let mut steps = next_steps(&verdict, &findings, &already_there, &arrived.commit, true);
    if let Some(stopped) = &arrived.stopped {
        let conflicts = stopped.conflicts();
        if !conflicts.is_empty() {
            fields.push(GovernField::Conflicts(conflicts));
        }
        steps.push(what_is_left(stopped, false));
    }
    let short: String = arrived.commit.chars().take(12).collect();
    if changes_hooks {
        let named = hooks.filter(|hooks| !hooks.is_empty()).map_or_else(|| "the folder git runs hooks from".to_string(), |hooks| hooks.join(", "));
        steps.push(format!("The update changes {named}, which git runs as a hook in this folder. Check it, then let {short} in."));
    }
    if changes_settings {
        steps.push(changes_your_settings(settings.as_deref(), &short));
    }
    if !steps.is_empty() {
        fields.push(GovernField::NextSteps(steps));
    }
    if releasable {
        fields.push(said(&result.output));
    } else if asks || HELD_VERDICTS.contains(&verdict.as_str()) {
        fields.push(GovernField::Decision(Decision::Held(held_decision(Path::new(repo), Path::new(checking.into_text), &arrived.commit, &verdict))));
    } else if let Some(GovernField::Decision(decision)) = unchecked(status, repo, "", None).0.pop() {
        fields.push(GovernField::Decision(decision));
    }
    (fields, code)
}

/// List what the update changes in the folder, each file in a conflict too. None when git could not.
fn changes_brought(checking: &Checking<'_>, arrived: &Arrived) -> Option<Vec<FileChange>> {
    let mut changes = changes_between(checking.git, &arrived.root, &arrived.base, arrived.files_at())?;
    changes.retain(|change| !change.mode.is_empty() || !arrived.paths.contains(&change.path));
    let listed: BTreeSet<Vec<u8>> = changes.iter().map(|change| change.path.clone()).collect();
    changes.extend(arrived.paths.iter().filter(|path| !listed.contains(*path)).map(|path| FileChange { path: path.clone(), mode: "100644".into(), blob: String::new() }));
    Some(changes)
}

/// Copy out and scan the files the update leaves in the folder and each other version it brings.
fn scan(checking: &Checking<'_>, result: &Replayed, arrived: &Arrived) -> Result<Scanned, String> {
    let open = absolute(Path::new(checking.repo));
    let open = std::fs::canonicalize(&open).unwrap_or(open);
    let store = result.holding.bare.join("objects");
    let files_at = arrived.files_at();
    let landing = copy_out_as_written(checking.git, checking.scratch, &open, &arrived.root, &store, files_at, &arrived.paths, "the files an update brought in", &[]);
    let sides: Vec<BlobCopies> = arrived.versions.iter().map(|(commit, names)| copy_out_as_written(checking.git, checking.scratch, &open, &arrived.root, &store, commit, names, "the files an update brings, as one side has them", &[])).collect();
    let fingerprint = checking.fingerprint();
    let let_in_commit = checking.let_in_commit(&open, fingerprint.as_ref()).unwrap_or_default();
    let folder = top_of(checking.git, Path::new(checking.repo));
    let scanning = checking.scanning()?;
    let mut every: Vec<(&BlobCopies, &[Vec<u8>])> = vec![(&landing, arrived.paths.as_slice())];
    every.extend(sides.iter().zip(&arrived.versions).map(|(copies, (_, names))| (copies, names.as_slice())));
    let update = Update { root: &arrived.root, tree: files_at, removed: removed_between(checking.git, &arrived.root, &arrived.base, files_at) };
    let found = scanning.scanner().arrived_with(&update, &every, &let_in_commit, folder.as_deref(), checking.generated_at()).map_err(|OutOfTime| "the check did not finish before its deadline".to_string())?;
    let mut document = found.report.to_document();
    for result in &mut document.results {
        for item in result.every_finding_mut() {
            item.description = (checking.describe)(item);
        }
    }
    let verdict = document.results.first().map_or("incomplete", |result| verdict_text(result.verdict)).to_string();
    let findings = document.results.first().map(|result| result.findings.clone()).unwrap_or_default();
    Ok(Scanned { fields: vec![GovernField::Scan(document)], code: found.code, verdict, findings, already_there: found.already_there, landing })
}

/// Answer a checked update that stays out of the folder: left to the user when clean, with the
/// command that brings in the checked commit for a pull, else held with no way to let it in.
#[allow(clippy::too_many_arguments)]
fn checked_and_left_out(checking: &Checking<'_>, arrived: &Arrived, mut fields: Vec<GovernField>, code: u8, verdict: &str, findings: &[saw_model::finding::Finding], already_there: &[saw_model::finding::Finding], clean: bool) -> Answer {
    let (repo, status) = (checking.repo, checking.status);
    let checked = Checked { verdict: Some(verdict), ..Checked::default() };
    if write_arrived_state(checking.into, arrived, &checking.state_id(), &checked).is_none() {
        return unchecked(status, repo, "the check could not finish", None);
    }
    if clean {
        let (mut answer, unchecked_code) = unchecked(status, repo, &arrived.left_out, None);
        if !arrived.bring_in.is_empty() {
            answer.retain(|field| !matches!(field, GovernField::Decision(_)));
            answer.push(GovernField::Decision(Decision::LeaveUnchanged(LeaveUnchangedDecision { choices: vec!["leave-unchanged".into()] })));
            answer.push(GovernField::NextSteps(vec![format!("To bring in exactly the commit saw checked, run `git {}`.", arrived.bring_in.join(" "))]));
        }
        fields.extend(answer);
        return (fields, unchecked_code);
    }
    status.write(Path::new(repo), "held", Some(verdict), &[NOT_APPLIED.into()], None);
    let mut steps = next_steps(verdict, findings, already_there, &arrived.commit, false);
    steps.push(format!("{}.", capitalised(&arrived.left_out)));
    fields.push(GovernField::NextSteps(steps));
    if !already_there.is_empty() {
        fields.push(GovernField::PreExisting(already_there.to_vec()));
    }
    (fields, if code == CLEAN { INCOMPLETE } else { code })
}
