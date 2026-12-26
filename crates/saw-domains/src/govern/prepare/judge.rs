//! Judges what a replayed command writes and stages, in the form it will be written: ready to
//! write, held, or left to the user.

use std::collections::BTreeSet;
use std::path::Path;

use saw_git::governed::Replayed;
use saw_git::governed::judged::{Content, GITLINK, folder_holds, judged_whole, moved_to};
use saw_git::governed::runs_from_the_folder::{Landing, own_settings_files, run_on_arrival};
use saw_git::governed::written::{bytes_as_written, copy_out_as_written, hex_sha256};
use saw_model::documents::govern::{Decision, GovernField};
use saw_model::documents::scan::Verdict;

use super::super::held::{HELD_VERDICTS, decision as held_decision, next_steps};
use super::answers::{Answer, CLEAN, INCOMPLETE, git_stopped, said, unchecked};
use super::lockfiles_after::Update;
use super::scan::OutOfTime;
use super::state::{Judged, write_replayed_state};
use super::Checking;

const MOST_READ_BEFORE: u64 = 1 << 20;

/// Write a verdict the way the scan document names it.
pub fn verdict_text(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Clean => "clean",
        Verdict::Residue => "residue",
        Verdict::Suspicious => "suspicious",
        Verdict::Infected => "infected",
    }
}

/// Say that an update changes files git reads the operator's settings from, or could, and what to do.
pub fn changes_your_settings(files: Option<&[String]>, update: &str) -> String {
    match files {
        Some(files) => format!("The update changes {}, which git reads your own settings from. Check it, then let {update} in.", files.join(", ")),
        None => format!("The update may change your own git settings, which did not load. Check it, then let {update} in."),
    }
}

/// Write a mode or object id git listed, which is ASCII, as text.
fn listed_word(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// List the index entries a replayed command stages whose content and mode the folder does not
/// hold and saw has not let in.
fn new_staged(checking: &Checking<'_>, result: &Replayed, let_in: &BTreeSet<Content>, let_in_commit: &str) -> Vec<Content> {
    let paths: Vec<Vec<u8>> = result.index.iter().map(|change| change.path.clone()).collect();
    let holds = folder_holds(checking.git, &result.holding, &paths, let_in_commit);
    let mut staged: Vec<Content> = Vec::new();
    for change in &result.index {
        for entry in &change.after {
            let (mode, oid) = (listed_word(&entry.0), listed_word(&entry.1));
            let content = (mode.clone(), oid.clone());
            let written = result.files.iter().find(|file| file.path == change.path).map(|file| (file.mode.clone(), file.blob.clone()));
            if change.before.contains(entry) || mode == GITLINK || holds.get(&change.path).is_some_and(|held| held.contains(&content))
                || written.as_ref() == Some(&content) || let_in.contains(&(change.path.clone(), mode.clone(), oid.clone()))
            {
                continue;
            }
            let staging = (change.path.clone(), mode, oid);
            if !staged.contains(&staging) {
                staged.push(staging);
            }
        }
    }
    staged
}

/// Scan what a replayed command writes and stages and answer: ready to write, held, or a reason
/// with a decision.
pub fn judge_replayed(checking: &Checking<'_>, result: &Replayed) -> Answer {
    let (repo, status) = (checking.repo, checking.status);
    let holding = &result.holding;
    let location = &holding.location;
    let own = location.folder_repository.as_deref();
    let writer = own.unwrap_or(&holding.work);
    let written_files: Vec<Content> = result.files.iter().filter(|change| !change.mode.is_empty()).map(|change| (change.path.clone(), change.mode.clone(), change.blob.clone())).collect();
    let fingerprint = checking.fingerprint();
    let let_in = own.map(|own| checking.blobs_let_in(own, fingerprint.as_ref())).unwrap_or_default();
    let let_in_commit = own.and_then(|own| checking.let_in_commit(own, fingerprint.as_ref())).unwrap_or_default();
    let judged: Vec<Vec<u8>> = written_files.iter().filter(|content| !let_in.contains(*content)).map(|(rel, _, _)| rel.clone()).collect();
    let staged = new_staged(checking, result, &let_in, &let_in_commit);
    status.write(Path::new(repo), "checking", None, &[], Some("scanning what arrived"));
    let store = holding.bare.join("objects");
    let written_paths: Vec<Vec<u8>> = written_files.iter().map(|(rel, _, _)| rel.clone()).collect();
    let as_written = if written_files.is_empty() { Some(Default::default()) } else { bytes_as_written(checking.git, checking.scratch, writer, &result.files_after, &written_paths, &store) };
    let Some(as_written) = as_written else { return unchecked(status, repo, "the files the command writes could not be read", None) };
    let beside: Vec<(Vec<u8>, String)> = staged.iter().map(|(rel, _, oid)| (rel.clone(), oid.clone())).collect();
    let landing = copy_out_as_written(checking.git, checking.scratch, writer, &holding.work, &store, &result.files_after, &judged, "the files an update brought in", &beside);
    let mut landed: Vec<Vec<u8>> = Vec::new();
    for rel in judged.iter().chain(staged.iter().map(|(rel, _, _)| rel)) {
        if !landed.contains(rel) {
            landed.push(rel.clone());
        }
    }
    let scanning = match checking.scanning() {
        Ok(scanning) => scanning,
        Err(reason) => return unchecked(status, repo, &reason, None),
    };
    let removed = result.files.iter().filter(|change| change.mode.is_empty()).map(|change| change.path.clone()).collect();
    let update = Update { root: &holding.work, tree: &result.files_after, removed };
    let arrived = match scanning.scanner().arrived(&update, &landing, &landed, &let_in_commit, own, checking.generated_at()) {
        Ok(arrived) => arrived,
        Err(OutOfTime) => return unchecked(status, repo, "the check did not finish before its deadline", None),
    };
    let mut document = arrived.report.to_document();
    for result in &mut document.results {
        for item in result.every_finding_mut() {
            item.description = (checking.describe)(item);
        }
    }
    let verdict = document.results.first().map_or("incomplete", |result| verdict_text(result.verdict)).to_string();
    let code = arrived.code;
    let scanned_clean = code == CLEAN && (verdict == "clean" || verdict == "residue");
    let top = location.work_tree.clone().unwrap_or_else(|| holding.work.clone());
    let changed: Vec<String> = written_files.iter().map(|(rel, _, _)| String::from_utf8_lossy(rel).into_owned()).collect();
    let before = |rel: &str| saw_git::attributes::regular_file(&top.join(rel), MOST_READ_BEFORE);
    let after = |rel: &str| as_written.get(rel.as_bytes()).cloned();
    let landing = Landing::of(checking.git, writer, &holding.work, &result.files);
    let runs = landing.as_ref().and_then(|landing| run_on_arrival(checking.git, writer, landing, &changed, &before, &after));
    let settings = landing.as_ref().and_then(|landing| own_settings_files(checking.git, writer, landing))
        .map(|settings| settings.into_iter().filter(|rel| runs.as_ref().is_none_or(|runs| !runs.contains(rel))).collect::<Vec<_>>());
    let runs_something = scanned_clean && runs.as_ref().is_none_or(|runs| !runs.is_empty());
    let changes_settings = scanned_clean && settings.as_ref().is_none_or(|settings| !settings.is_empty());
    let asks = runs_something || changes_settings;
    let writable = location.writable && result.finished && result.state_left.is_empty();
    let moved = moved_to(checking.git, holding);
    let already_there = arrived.already_there;
    let findings = document.results.first().map(|result| result.findings.clone()).unwrap_or_default();
    let mut answer = vec![GovernField::Scan(document)];
    if !already_there.is_empty() {
        answer.push(GovernField::PreExisting(already_there.clone()));
    }
    let mut steps = next_steps(&verdict, &findings, &already_there, &moved, writable);
    if runs_something {
        let named = runs.filter(|runs| !runs.is_empty()).map_or_else(|| "the folder git runs hooks from".to_string(), |runs| runs.join(", "));
        steps.push(format!("The update changes {named}, which git or a hook manager runs as a hook in this folder. Check it, then let it in."));
    }
    if changes_settings {
        steps.push(changes_your_settings(settings.as_deref(), "it"));
    }
    if !steps.is_empty() {
        answer.push(GovernField::NextSteps(steps));
    }
    if !writable {
        return checked_and_not_written(checking, result, answer, code, &verdict, scanned_clean);
    }
    let releasable = scanned_clean && !asks;
    let strictly_clean = code == CLEAN && verdict == "clean" && already_there.is_empty();
    let mut judged_now: BTreeSet<Content> = written_files.iter().chain(staged.iter()).cloned().collect();
    judged_now.extend(let_in.iter().cloned());
    let whole = scanned_clean && !moved.is_empty() && judged_whole(checking.git, &holding.bare, &moved, &judged_now, &let_in_commit);
    let applied_mark = whole.then(|| checking.clean_key(&moved, fingerprint.as_ref())).flatten();
    let mut blobs: Vec<Content> = Vec::new();
    for content in written_files.iter().chain(staged.iter()) {
        if !blobs.contains(content) {
            blobs.push(content.clone());
        }
    }
    let state_id = checking.state_id();
    let judgement = Judged {
        releasable,
        verdict: verdict.clone(),
        asks,
        clean_mark: applied_mark.clone().filter(|_| strictly_clean),
        applied_mark,
        written: as_written.iter().map(|(name, data)| (name.clone(), hex_sha256(data))).collect(),
        let_in: blobs,
        policy: fingerprint.as_ref().map(|found| found.as_text().to_string()),
        moved_to: moved.clone(),
    };
    if write_replayed_state(checking.into, result, &state_id, &judgement).is_none() {
        return unchecked(status, repo, "the check could not finish", None);
    }
    answer.push(GovernField::StateId(state_id));
    if releasable {
        status.write(Path::new(repo), "checking", Some(&verdict), &[], Some("checked; ready to apply"));
        answer.push(said(&result.output));
        return (answer, code);
    }
    status.write(Path::new(repo), "held", Some(&verdict), &["the update was not applied; the open folder is unchanged".into()], None);
    let decision = if asks || HELD_VERDICTS.contains(&verdict.as_str()) {
        let commit = if moved.is_empty() { result.files_after.clone() } else { moved };
        Decision::Held(held_decision(Path::new(repo), Path::new(checking.into_text), &commit, &verdict))
    } else {
        match unchecked(status, repo, "", None).0.pop() {
            Some(GovernField::Decision(decision)) => decision,
            _ => return (answer, code),
        }
    };
    answer.push(GovernField::Decision(decision));
    (answer, code)
}

/// Answer a judged command saw does not write into the folder itself: held with no way to let it
/// in when the check found something, else the decision to run it as typed. Never a success.
fn checked_and_not_written(checking: &Checking<'_>, result: &Replayed, mut answer: Vec<GovernField>, code: u8, verdict: &str, clean: bool) -> Answer {
    if HELD_VERDICTS.contains(&verdict) {
        checking.status.write(Path::new(checking.repo), "held", Some(verdict), &["the command did not run; the folder is unchanged".into()], None);
        return (answer, if code == CLEAN { INCOMPLETE } else { code });
    }
    let reason = if !result.finished {
        git_stopped(&result.said)
    } else if clean {
        "saw checked what the command writes, but cannot write it into this folder itself".to_string()
    } else {
        "the check could not finish".to_string()
    };
    let (fields, unchecked_code) = unchecked(checking.status, checking.repo, &reason, None);
    answer.extend(fields);
    (answer, unchecked_code)
}

