//! `saw discard` across GitHub repositories: each repository's fix branches deleted and its fix pull
//! requests closed by its `owner/name`, with no copy of it made.

use std::io::{self, Write};

use saw_act::fix::kept_on_github_for;
use saw_act::pull_request::close_fix_pull_requests;
use saw_git::remote::GithubCloner;
use saw_model::fix_branch::{FIX_BRANCH, names_a_fix_branch};
use saw_model::fix_report::discarded::{DiscardOutcome, Discarded, every_branch_settled};
use saw_model::fix_report::kept_branch::{KeptBranch, Place};
use saw_present::fix_report::discard_line::{DiscardDone, discard_line};
use saw_ui::live_output::{show_spinner_while, Typewriter};

use crate::commands::remote_sweep::{SweepReach, SweepTargets, repositories_word};
use crate::commands::remote_targets::{LIST_UNREAD, NamedOnLine, remote_scope};

/// Discard what `saw fix` left on each GitHub repository the sweep resolves, one line per repository, beside a spinner when `live`.
pub fn discard_remote(reach: &SweepReach<'_>, named: &NamedOnLine<'_>, branch: bool, pr: bool, live: bool, err: &mut (dyn Write + Send)) -> io::Result<Discarded> {
    let Some(targets) = reach.targets(named, err)? else { return Ok(Discarded::nothing(false)) };
    let outcomes = if targets.slugs.is_empty() { Vec::new() } else { discard_each(reach, named, &targets, (branch, pr, live), err)? };
    if !targets.complete {
        writeln!(err, "{LIST_UNREAD}")?;
    }
    let complete = targets.complete && outcomes.iter().all(|outcome| outcome.complete);
    Ok(Discarded { outcomes, complete })
}

/// Discard on each repository a sweep resolved.
fn discard_each(reach: &SweepReach<'_>, named: &NamedOnLine<'_>, targets: &SweepTargets, (branch, pr, live): (bool, bool, bool), err: &mut (dyn Write + Send)) -> io::Result<Vec<DiscardOutcome>> {
    let count = targets.slugs.len();
    Typewriter::new(err, live).line(&format!("Discarding across {count} GitHub {} ({})…", repositories_word(count), remote_scope(named, reach.accounts)))?;
    let mut outcomes = Vec::new();
    for (index, slug) in targets.slugs.iter().enumerate() {
        Typewriter::new(err, live).line(&format!("  [{}/{count}] {slug}", index + 1))?;
        let (token, refusal) = reach.acting_token(targets, slug);
        let mut parts = Vec::new();
        if let Some(refusal) = refusal {
            parts.push(DiscardOutcome::unfinished(refusal));
        } else {
            let cloner = reach.cloner(token.as_deref());
            show_spinner_while(&format!("discarding {slug}…"), err, live, || {
                if branch {
                    parts.push(remote_branches_discarded(&cloner, reach, slug, token.as_deref()));
                }
                if pr {
                    let heads = cloner.branches_starting(slug, FIX_BRANCH);
                    parts.push(close_fix_pull_requests(reach.fetch, slug, heads.as_deref(), token.as_deref()));
                }
            });
        }
        let outcome = DiscardOutcome::joined(&parts);
        Typewriter::new(err, live).line(&format!("      → {}", outcome.line))?;
        outcomes.push(outcome);
    }
    Ok(outcomes)
}

/// Delete a GitHub repository's fix branches, keeping each that holds a commit of the operator's, and say what became of them.
fn remote_branches_discarded(cloner: &GithubCloner<'_>, reach: &SweepReach<'_>, slug: &str, token: Option<&str>) -> DiscardOutcome {
    let Some(branches) = cloner.branch_tips(slug, "") else { return DiscardOutcome::unfinished(format!("{slug}: FAILED to list remote branches")) };
    let (mut deleted, mut failed, mut kept) = (Vec::new(), Vec::new(), Vec::new());
    for tip in branches.iter().filter(|tip| names_a_fix_branch(&tip.name)) {
        let (name, shown) = (tip.name.clone(), format!("remote {}", tip.name));
        match kept_on_github_for(reach.fetch, slug, &branches, tip, token) {
            Some(kept_for) => kept.push(KeptBranch { place: Place::Github, name, kept_for }),
            None if cloner.delete_branch(reach.scratch, slug, tip) => deleted.push(shown),
            None => failed.push(shown),
        }
    }
    let done = DiscardDone { folder: "", deleted: &deleted, failed: &failed, kept: &kept, origin_unchecked: false, never_pushed: false };
    DiscardOutcome { line: discard_line(slug, &done), complete: every_branch_settled(&failed, &kept) }
}
