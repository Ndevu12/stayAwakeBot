//! Answers continuing a rebase in progress in the open folder: run as typed when what is left is
//! what saw checked or a check of each commit left finds nothing, else held or left to the user.

use std::path::Path;

use saw_git::governed::in_progress::{RebaseLeft, changed_by, objects_of, rebase_left};
use saw_git::governed::refusal::RUNS_OTHER_COMMANDS;
use saw_git::governed::written::{BlobCopies, copy_out_as_written};
use saw_model::documents::govern::{Decision, GovernField, LeaveUnchangedDecision};

use super::super::carried::{carried, carried_onto};
use super::super::held::{absolute, next_steps};
use super::answers::{Answer, CLEAN, INCOMPLETE, unchecked};
use super::before_replay::BRINGS_NOTHING;
use super::judge::verdict_text;
use super::lockfiles_after::{Update, removed_between};
use super::Checking;

const CANNOT: &str = "the rest of this rebase could not be checked";

fn passthrough(reason: &str) -> Answer {
    (vec![GovernField::Passthrough(true), GovernField::Reason(reason.into())], CLEAN)
}

/// Answer continuing a rebase in progress in the open folder: run as typed, held with leaving the
/// folder the one choice, or answered as starting it would be.
pub fn continuing_a_rebase(checking: &Checking<'_>) -> Answer {
    let (repo, status, git) = (checking.repo, checking.status, checking.git);
    let (onto, picks, only_picks) = match rebase_left(git, Path::new(repo)) {
        RebaseLeft::NoneInProgress => return passthrough(BRINGS_NOTHING),
        RebaseLeft::Unreadable(why) => return unchecked(status, repo, why, None),
        RebaseLeft::Left { onto, picks, only_picks } => (onto, picks, only_picks),
    };
    let carried_here = carried_onto(status, Path::new(repo)).as_deref() == Some(onto.as_str());
    if !only_picks {
        if !carried_here {
            return unchecked(status, repo, RUNS_OTHER_COMMANDS, None);
        }
        return rebase_held(checking, "the rest of this rebase cannot be checked", None, INCOMPLETE, Vec::new());
    }
    if carried_here && carried(status, Path::new(repo), &onto, &picks) {
        return passthrough("the rest of the rebase is what saw checked");
    }
    let cannot = || if carried_here { rebase_held(checking, CANNOT, None, INCOMPLETE, Vec::new()) } else { unchecked(status, repo, CANNOT, None) };
    let open = absolute(Path::new(repo));
    let open = std::fs::canonicalize(&open).unwrap_or(open);
    let store = objects_of(git, Path::new(repo));
    let mut sides = Vec::new();
    for pick in &picks {
        let Some(changed) = changed_by(git, Path::new(repo), pick) else { return cannot() };
        sides.push((copy_out_as_written(git, checking.scratch, &open, Path::new(repo), &store, pick, &changed, "the commits a rebase has left", &[]), changed));
    }
    let Ok(scanning) = checking.scanning() else { return cannot() };
    let landing = BlobCopies::default();
    let mut every: Vec<(&BlobCopies, &[Vec<u8>])> = vec![(&landing, &[])];
    every.extend(sides.iter().map(|(copies, changed)| (copies, changed.as_slice())));
    let (before, last) = (picks.first().map_or_else(|| onto.clone(), |first| format!("{first}^")), picks.last().unwrap_or(&onto));
    let update = Update { root: Path::new(repo), tree: last, removed: removed_between(git, Path::new(repo), &before, last) };
    let Ok(found) = scanning.scanner().arrived_with(&update, &every, "", None, checking.generated_at()) else { return cannot() };
    let mut document = found.report.to_document();
    for result in &mut document.results {
        for item in result.every_finding_mut() {
            item.description = (checking.describe)(item);
        }
    }
    let verdict = document.results.first().map(|result| verdict_text(result.verdict).to_string());
    if found.code == CLEAN && matches!(verdict.as_deref(), Some("clean" | "residue")) {
        return passthrough("the rest of the rebase was checked");
    }
    if found.code == INCOMPLETE && !carried_here {
        let (answer, code) = unchecked(status, repo, CANNOT, None);
        let mut fields = vec![GovernField::Scan(document)];
        fields.extend(answer);
        return (fields, code);
    }
    let findings = document.results.first().map(|result| result.findings.clone()).unwrap_or_default();
    let steps = next_steps(verdict.as_deref().unwrap_or("incomplete"), &findings, &[], &onto, false);
    rebase_held(checking, "the rest of this rebase brings what the check held", Some(GovernField::Scan(document)), found.code, steps)
}

/// Answer a rebase whose rest is held, offering only to leave the folder. Never a success.
fn rebase_held(checking: &Checking<'_>, reason: &str, scan: Option<GovernField>, code: u8, mut steps: Vec<String>) -> Answer {
    checking.status.write(Path::new(checking.repo), "held", None, &[reason.to_string()], None);
    steps.push("To leave the rebase, run `git rebase --abort`.".into());
    let mut fields = vec![
        GovernField::Reason(reason.into()),
        GovernField::Decision(Decision::LeaveUnchanged(LeaveUnchangedDecision { choices: vec!["leave-unchanged".into()] })),
        GovernField::NextSteps(steps),
    ];
    fields.extend(scan);
    (fields, if code == CLEAN { INCOMPLETE } else { code })
}
