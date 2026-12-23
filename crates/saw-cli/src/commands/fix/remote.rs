//! `saw fix` across GitHub repositories: each one cloned into a folder of the run, its fix built there
//! and opened or updated as its pull request.

use std::io::{self, Write};
use std::path::Path;

use saw_git::remote::{GitRunner, GithubCloner, GithubToken};
use saw_platform::env::Environment;
use saw_platform::sandbox::scratch::Scratch;
use saw_ui::live_output::show_spinner_while;

use saw_act::remediator::{FixOutcome, FixVerdict, Progress, SweepItems, graded_fix, review, run_fix_sweep, run_fix_sweep_on_workers};

use super::pull_request::repository_token;
use crate::commands::remote_sweep::{SweepReach, SweepTargets, repositories_word};
use crate::commands::remote_targets::{LIST_NAME, LIST_UNREAD, NamedOnLine, remote_scope};

/// How many commits of each repository a sweep clones.
const CLONE_DEPTH: i64 = 50;

/// What acts on the repositories of a sweep on several workers, each worker building its own parts on its own thread.
pub trait RemoteFixWorkers: Sync {
    type Verdict: FixVerdict + Send;
    /// What one worker builds before its first repository.
    type Worker;
    /// Build one worker's parts, or say why they could not be built.
    fn worker(&self) -> Result<Self::Worker, String>;
    /// What a worker clones with and the folder of the run its clones go in.
    fn cloning<'w>(&'w self, worker: &'w Self::Worker) -> (&'w dyn GitRunner, &'w Scratch);
    /// Open the fix pull request from a clone with a worker's parts.
    fn submit(&self, worker: &Self::Worker, clone: &Path, slug: &str, token: Option<&str>) -> Result<Self::Verdict, String>;
}

/// Fix each GitHub repository the sweep resolves, one outcome per repository, up to `workers` at once:
/// `submit(clone, slug, token)` opens its pull request from the clone on one worker, `on_workers` on more.
/// None for a sweep that stopped before the first, having said why.
#[allow(clippy::too_many_arguments)]
pub fn fix_remote<W: RemoteFixWorkers>(
    reach: &SweepReach<'_>,
    named: &NamedOnLine<'_>,
    submit: &dyn Fn(&Path, &str, Option<&str>, bool) -> W::Verdict,
    on_workers: &W,
    progress: &dyn Progress,
    workers: usize,
    attended: bool,
    err: &mut dyn Write,
) -> io::Result<Option<Vec<FixOutcome<W::Verdict>>>> {
    let Some(targets) = reach.targets(named, err)? else { return Ok(None) };
    let mut outcomes = if targets.slugs.is_empty() { Vec::new() } else { fix_each(reach, named, &targets, (submit, on_workers), progress, workers, attended, err)? };
    if !targets.complete {
        writeln!(err, "{LIST_UNREAD}")?;
        outcomes.push(review(LIST_UNREAD.to_string(), LIST_NAME));
    }
    Ok(Some(outcomes))
}

/// Fix each repository a sweep resolved.
#[allow(clippy::too_many_arguments)]
fn fix_each<W: RemoteFixWorkers>(
    reach: &SweepReach<'_>,
    named: &NamedOnLine<'_>,
    targets: &SweepTargets,
    (submit, on_workers): (&dyn Fn(&Path, &str, Option<&str>, bool) -> W::Verdict, &W),
    progress: &dyn Progress,
    workers: usize,
    attended: bool,
    err: &mut dyn Write,
) -> io::Result<Vec<FixOutcome<W::Verdict>>> {
    let count = targets.slugs.len();
    let scope = remote_scope(&NamedOnLine { slugs: named.slugs, users: &[], orgs: &[] }, reach.accounts);
    writeln!(err, "Sweeping {count} GitHub {} ({scope})…", repositories_word(count))?;
    progress.start(count);
    let workers = workers.min(count);
    if workers > 1 {
        let items = RemoteItems { on_workers, targets, environment: reach.environment, attended };
        return Ok(run_fix_sweep_on_workers(&targets.slugs, &items, progress, workers));
    }
    let make_outcome = |index: usize, spin: bool| {
        let slug = &targets.slugs[index];
        let (token, refusal) = reach.acting_token(targets, slug);
        if let Some(refusal) = refusal {
            return review(format!("{slug}: {refusal}"), slug);
        }
        cloned_outcome(slug, token.as_deref(), reach.git, reach.scratch, spin, attended, |clone| Ok(submit(clone, slug, token.as_deref(), spin)))
    };
    Ok(run_fix_sweep(&targets.slugs, &make_outcome, progress))
}

/// Clone one repository into a folder of the run and grade the fix `submit` opens from it, the clone released after.
fn cloned_outcome<V: FixVerdict>(
    slug: &str,
    token: Option<&str>,
    git: &dyn GitRunner,
    scratch: &Scratch,
    spin: bool,
    attended: bool,
    submit: impl FnOnce(&Path) -> Result<V, String>,
) -> FixOutcome<V> {
    let Ok(folder) = scratch.new_dir("a clone", None) else { return review(format!("{slug}: clone failed (check token access)"), slug) };
    let clone = folder.join("repo");
    let cloner = GithubCloner::new(git, token.map(|token| GithubToken::new(token.to_string())));
    let cloned = show_spinner_while(&format!("cloning {slug}…"), &mut std::io::stderr(), spin, || cloner.clone_into(slug, CLONE_DEPTH, &clone));
    let outcome = if cloned {
        graded_fix(|| submit(&clone).map(Some), slug, attended)
    } else {
        review(format!("{slug}: clone failed (check token access)"), slug)
    };
    let why = scratch.release_path(&folder);
    if !why.is_empty() {
        eprintln!("saw: left behind the clone at {}: {why}", folder.display());
    }
    outcome
}

/// The repositories of a sweep acted on by several workers, each cloning and opening its fix with its own parts.
struct RemoteItems<'a, W> {
    on_workers: &'a W,
    targets: &'a SweepTargets,
    environment: &'a Environment,
    attended: bool,
}

impl<W: RemoteFixWorkers> SweepItems for RemoteItems<'_, W> {
    type Verdict = W::Verdict;
    type Worker = Result<W::Worker, String>;

    fn worker(&self) -> Result<W::Worker, String> {
        self.on_workers.worker()
    }

    fn outcome(&self, worker: &mut Result<W::Worker, String>, index: usize) -> FixOutcome<W::Verdict> {
        let slug = &self.targets.slugs[index];
        let worker = match worker {
            Ok(worker) => worker,
            Err(why) => return review(format!("{slug}: error — {why}"), slug),
        };
        let (token, refusal) = repository_token(self.targets.token.as_deref(), self.targets.source.as_deref(), Some(slug), self.environment);
        if let Some(refusal) = refusal {
            return review(format!("{slug}: {refusal}"), slug);
        }
        let (git, scratch) = self.on_workers.cloning(worker);
        cloned_outcome(slug, token.as_deref(), git, scratch, false, self.attended, |clone| self.on_workers.submit(worker, clone, slug, token.as_deref()))
    }
}
