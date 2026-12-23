//! `saw discard` across GitHub repositories: each repository's fix branches deleted and its fix pull
//! requests closed by its `owner/name`, with no copy of it made.

use std::io::{self, Write};

use saw_act::pull_request::close_fix_pull_requests;
use saw_git::remote::GithubCloner;
use saw_model::fix_branch::FIX_BRANCH;
use saw_platform::sandbox::scratch::Scratch;
use saw_present::fix_report::discard_line::{DiscardDone, discard_line};

use crate::commands::remote_sweep::{SweepReach, SweepTargets, repositories_word};
use crate::commands::remote_targets::{LIST_UNREAD, NamedOnLine, remote_scope};

/// What became of each repository of a discard, and whether the run was given every repository.
pub struct Discarded {
    pub outcomes: Vec<String>,
    pub complete: bool,
}

/// Discard what `saw fix` left on each GitHub repository the sweep resolves, one line per repository.
pub fn discard_remote(reach: &SweepReach<'_>, named: &NamedOnLine<'_>, branch: bool, pr: bool, err: &mut dyn Write) -> io::Result<Discarded> {
    let Some(targets) = reach.targets(named, err)? else { return Ok(Discarded { outcomes: Vec::new(), complete: true }) };
    let outcomes = if targets.slugs.is_empty() { Vec::new() } else { discard_each(reach, named, &targets, (branch, pr), err)? };
    if !targets.complete {
        writeln!(err, "{LIST_UNREAD}")?;
    }
    Ok(Discarded { outcomes, complete: targets.complete })
}

/// Discard on each repository a sweep resolved.
fn discard_each(reach: &SweepReach<'_>, named: &NamedOnLine<'_>, targets: &SweepTargets, (branch, pr): (bool, bool), err: &mut dyn Write) -> io::Result<Vec<String>> {
    let count = targets.slugs.len();
    writeln!(err, "Discarding across {count} GitHub {} ({})…", repositories_word(count), remote_scope(named, reach.accounts))?;
    let mut outcomes = Vec::new();
    for (index, slug) in targets.slugs.iter().enumerate() {
        writeln!(err, "  [{}/{count}] {slug}", index + 1)?;
        let (token, refusal) = reach.acting_token(targets, slug);
        let mut parts = Vec::new();
        if let Some(refusal) = refusal {
            parts.push(refusal);
        } else {
            let cloner = reach.cloner(token.as_deref());
            if branch {
                parts.push(remote_branches_discarded(&cloner, reach.scratch, slug));
            }
            if pr {
                let heads = cloner.branches_starting(slug, FIX_BRANCH);
                parts.push(close_fix_pull_requests(reach.fetch, slug, heads.as_deref(), token.as_deref()));
            }
        }
        let outcome = parts.join("  ·  ");
        writeln!(err, "      → {outcome}")?;
        outcomes.push(outcome);
    }
    Ok(outcomes)
}

/// Delete every fix branch of a GitHub repository, and say what became of them.
fn remote_branches_discarded(cloner: &GithubCloner<'_>, scratch: &Scratch, slug: &str) -> String {
    let Some(listed) = cloner.branches_starting(slug, FIX_BRANCH) else { return format!("{slug}: FAILED to list remote branches") };
    let (mut deleted, mut failed) = (Vec::new(), Vec::new());
    for name in &listed {
        let kept = if cloner.delete_branch(scratch, slug, name) { &mut deleted } else { &mut failed };
        kept.push(format!("remote {name}"));
    }
    discard_line(slug, &DiscardDone { deleted: &deleted, failed: &failed, origin_unchecked: false, never_pushed: false })
}
