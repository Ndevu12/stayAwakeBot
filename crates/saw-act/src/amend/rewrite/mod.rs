//! The local rewrite of `saw fix amend`: the repair plan applied, the commits rebuilt without the
//! payload, the old history captured and the branches moved, up to where delivery begins.

mod arrivals;
mod asked;
mod checks;
mod committer;
mod copies;
mod delivery;
mod git_repairs;
mod line_origins;
mod moves;
mod own_lines;
mod past;
mod plan_state;
mod rebuilt;
mod remembering;
mod targets;
mod verified;

use std::path::Path;

use saw_git::Git;
use saw_git::history::GitRepo;
use saw_git::own_view::OwnView;
use saw_model::fix_report::amend_outcome::{AmendOutcome, DETAIL_ROOM, Reason, names_that_fit};
use saw_model::fix_report::cause::Cause;
use saw_platform::env::Environment;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;
use serde_json::Value;

use super::history::{ByEveryName, CommittedFiles, Placing, Reading, VersionScan};
use super::plan::PlanRepo;
use crate::fix::FolderScan;
use crate::fix::arrival_decisions::{put_back, saved_state};
use crate::fix::arrival_questions::Asking;
use crate::remediation::oracle::Survives as Oracle;

pub use delivery::deliver;
pub use moves::ReadyToDeliver;
pub use plan_state::CleanStep;
pub use remembering::Remembering;

use plan_state::Plan;

/// What GitHub answers a rewrite: the account's signing keys, the signed-in account and a branch's head on the remote.
pub struct RewriteGithub<'a> {
    pub signing_keys: &'a dyn Fn() -> Vec<String>,
    pub account: &'a dyn Fn() -> Option<Value>,
    /// The remote head of a branch: None when it could not be read, Some(None) when it is absent.
    pub remote_head: &'a dyn Fn(&str) -> Option<Option<String>>,
}

/// One repository's rewrite: where it is, how it is shown and judged, and who answers for it.
pub struct RewriteRun<'a> {
    pub git: &'a Git,
    pub scratch: &'a Scratch,
    pub repo: &'a Path,
    pub display: &'a str,
    pub slug: &'a str,
    pub token: Option<&'a str>,
    pub environment: &'a Environment,
    pub placing: &'a Placing<'a>,
    pub versions: &'a dyn VersionScan,
    pub committed: &'a dyn CommittedFiles,
    pub github: &'a RewriteGithub<'a>,
    /// Where the operator's own git config lives, the repository when None.
    pub operator_context: Option<&'a Path>,
    /// Whether the operator's uncommitted changes in the repository are carried across the move.
    pub keep_operator_changes: bool,
}

/// What the local rewrite came to: a refusal, or rewritten branches ready to deliver.
pub enum Rewritten {
    Refused(AmendOutcome),
    Ready(Box<ReadyToDeliver>),
}

impl Rewritten {
    /// Add reasons to the refusal, or to what delivery reports.
    fn with_reasons(self, reasons: Vec<Reason>) -> Rewritten {
        match self {
            Rewritten::Refused(outcome) => Rewritten::Refused(outcome.with_reasons(reasons)),
            Rewritten::Ready(mut ready) => {
                ready.added_reasons.extend(reasons);
                Rewritten::Ready(ready)
            }
        }
    }
}

/// The older payload versions whose removal would stop what the rewrite does, by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OlderWorkBlocked(pub Vec<String>);

/// What the history pass learned that the checkout pass acts on, and the merges its scan left unchecked.
#[derive(Debug, Default, Clone)]
pub struct Found {
    pub confirmed: bool,
    pub merges_left_unchecked: String,
}

/// Rewrite the history that carries a confirmed payload up to delivery, once more without the older commits when their versions would stop it.
pub fn rewrite_history(run: &RewriteRun<'_>, scan: &FolderScan, resolver: Option<Asking<'_>>, found: &mut Found) -> Rewritten {
    let remembered = resolver.map(|resolver| std::cell::RefCell::new(Remembering::new(resolver)));
    let asking: Option<Asking<'_>> = remembered.as_ref().map(|cell| cell as Asking<'_>);
    let kept = saved_state(run.environment, run.slug);
    let outcome = match history_outcome(run, scan, asking, found, true) {
        Ok(outcome) => outcome,
        Err(OlderWorkBlocked(names)) => {
            if kept.as_ref().is_none_or(|kept| !put_back(run.environment, run.slug, kept)) {
                return Rewritten::Refused(plan_state::refused_alone(run.display, Reason::with(Cause::HistoryUnreadable, "the record of earlier answers", "")));
            }
            *found = Found::default();
            let again = history_outcome(run, scan, asking, found, false).unwrap_or_else(|_| Rewritten::Refused(plan_state::refused_alone(run.display, Reason::bare(Cause::PayloadStillReachable))));
            again.with_reasons(vec![Reason::with(Cause::PayloadNeedsManualRecovery, &names.len().to_string(), &names_that_fit(&names, DETAIL_ROOM))])
        }
    };
    if found.merges_left_unchecked.is_empty() {
        return outcome;
    }
    outcome.with_reasons(vec![Reason::with(Cause::MergesLeftUnchecked, &found.merges_left_unchecked, "")])
}

/// One pass of the rewrite, reading the commits older than it when `read_older`.
fn history_outcome(run: &RewriteRun<'_>, scan: &FolderScan, resolver: Option<Asking<'_>>, found: &mut Found, read_older: bool) -> Result<Rewritten, OlderWorkBlocked> {
    let objects = GitRepo::new(run.repo, run.git, None);
    let view = OwnView::new(run.git, None, run.repo);
    let plan_repo = PlanRepo::new(run.git, run.repo, &objects, &view);
    let targets::Scanned { scan, linked, only_in_folder } = match targets::scan_to_plan(run, &objects, scan, found) {
        Ok(planned) => planned,
        Err(refusal) => return Ok(Rewritten::Refused(refusal)),
    };
    let judge = ByEveryName { judge: run.placing.judge, linked: &linked };
    let run = &RewriteRun { placing: &Placing { judge: &judge, ..*run.placing }, ..*run };
    let oracle = Oracle::new(&objects, run.placing.judge);
    let survives = |treeish: &str, path: &SurrogateText| oracle.check(treeish, &path.with_surrogates_replaced());
    let reading = Reading { git: run.git, repo: run.repo, objects: &objects, display: run.display, scan: run.versions };
    let at = plan_state::At { run, objects: &objects, view: &view, plan_repo: &plan_repo, survives: &survives, reading: &reading, resolver, linked: &linked };
    let mut plan = Plan::default();
    if let Some(refusal) = targets::plan_targets(&at, scan, &only_in_folder, &mut plan) {
        return Ok(Rewritten::Refused(refusal));
    }
    if let Some(refusal) = asked::put_to_the_operator(&at, &mut plan) {
        return Ok(Rewritten::Refused(refusal));
    }
    let mut history = past::read_history(&at, &mut plan, read_older);
    if let Some(refusal) = history.refusal.take() {
        return Ok(Rewritten::Refused(refusal));
    }
    own_lines::keep_the_operators_lines(&at, &mut plan, &history);
    let settled = arrivals::settle_arrivals(&at, &mut plan, &history);
    if let Some(refusal) = past::nothing_to_rewrite(&at, &plan, &history, &settled) {
        return Ok(Rewritten::Refused(refusal));
    }
    let checked = match checks::check_heads(&at, &mut plan, &history, &settled) {
        Ok(checked) => checked,
        Err(refusal) => return Ok(Rewritten::Refused(refusal)),
    };
    let rebuilt = match rebuilt::rebuild(&at, &mut plan, &history, checked)? {
        Ok(rebuilt) => rebuilt,
        Err(refusal) => return Ok(Rewritten::Refused(refusal)),
    };
    Ok(moves::move_branches(&at, plan, history, settled, rebuilt))
}
