//! `saw fix` over local repositories: prepare a fix branch for each, or open its PR with `--pr`.

use saw_utils::encodings::surrogate_text::SurrogateText;
use std::cell::OnceCell;
use std::path::{Path, PathBuf};

use super::outcome::{FixOutcome, graded_fix, review};
use super::services::{FixOnWorkers, FixVerdict, FixWorkers, Progress};
use super::sweep::{SweepItems, run_fix_sweep, run_fix_sweep_on_workers};
use super::targets::{bases_for, item_label, local_patterns, named_but_absent, shown_from_home};

/// Fix the local repositories the paths name, one outcome per repository and base, asking the operator when
/// `has_resolver` and a single item is fixed. None for a run that stopped before the first, having said why.
pub fn fix_local<S>(
    services: &S,
    progress: &dyn Progress,
    paths: &[SurrogateText],
    publish: bool,
    branches: &[String],
    workers: usize,
    has_resolver: bool,
) -> Option<Vec<FixOutcome<S::Verdict>>>
where
    S: FixOnWorkers,
{
    let home = services.home();
    let missing = named_but_absent(paths, &home);
    if !missing.is_empty() {
        progress.refusal(&format!("error: no such path: {}", missing.join(", ")));
        return None;
    }
    let patterns = local_patterns(paths, true, || services.enclosing_repo_root(), || services.bare_run_targets());
    let repos = services.local_repos(&patterns, true);
    if repos.is_empty() {
        progress.refusal(&services.no_repository_in(&patterns));
        return Some(Vec::new());
    }
    let (mut token, mut source) = (None, None);
    if publish {
        (token, source) = services.resolve_token();
        if let Some(refusal) = services.preflight(token.as_deref()) {
            progress.refusal(&refusal);
            return None;
        }
    }
    let mut items: Vec<(PathBuf, Option<String>)> = Vec::new();
    let mut refused = Vec::new();
    for repo in &repos {
        let display = shown_from_home(repo, &home);
        let (bases, missing) = bases_for(branches, |name| services.ref_exists(repo, name));
        for name in missing {
            let line = format!("{display}: error — no branch '{name}'. Check the name, or omit --branch to fix the repository default.");
            progress.refusal(&format!("      → {line}"));
            refused.push(review(line, &display));
        }
        items.extend(bases.into_iter().map(|base| (repo.clone(), base)));
    }
    if items.is_empty() {
        return Some(refused);
    }
    let verb = if publish { "Opening PRs for" } else { "Preparing fixes for" };
    progress.line(&format!("{verb} {} target{}…", items.len(), if items.len() == 1 { "" } else { "s" }));
    let asking = has_resolver && items.len() == 1;
    let attended = services.attended();
    let labels: Vec<String> = items.iter().map(|(repo, base)| item_label(&shown_from_home(repo, &home), base.as_deref())).collect();
    let acting = Acting { items: &items, labels: &labels, publish, token: token.as_deref(), source: source.as_deref(), attended };
    let opened = OnceCell::new();
    let make_outcome = |index: usize, spin: bool| {
        opened.get_or_init(|| services.open_all(&items));
        let spin = spin && !asking;
        acting.outcome(index, |repo, token, source| services.act_token(token, source, repo), |repo, base, act| match act {
            Act::Prepare => services.prepare_fix(repo, base, spin, asking),
            Act::Submit(token) => services.submit_fix_pr(repo, token, base, spin, asking),
        })
    };
    progress.start(items.len());
    let workers = workers.min(labels.len());
    if workers <= 1 {
        refused.extend(run_fix_sweep(&labels, &make_outcome, progress));
    } else {
        services.open_all(&items);
        refused.extend(run_fix_sweep_on_workers(&labels, &OnWorkers { acting, workers: services.workers() }, progress, workers));
    }
    Some(refused)
}

/// What acting on one item of a fix reads: the items, their labels, whether a PR is opened, the operator's token and whether the operator is there.
struct Acting<'a> {
    items: &'a [(PathBuf, Option<String>)],
    labels: &'a [String],
    publish: bool,
    token: Option<&'a str>,
    source: Option<&'a str>,
    attended: bool,
}

impl Acting<'_> {
    /// One item's outcome: its fix prepared, or with `--pr` its PR opened with the token that acts on it, graded.
    fn outcome<V: FixVerdict>(
        &self,
        index: usize,
        act_token: impl FnOnce(&Path, Option<&str>, Option<&str>) -> (Option<String>, Option<String>),
        act: impl FnOnce(&Path, Option<&str>, Act<'_>) -> Result<Option<V>, String>,
    ) -> FixOutcome<V> {
        let (repo, base) = &self.items[index];
        let display = &self.labels[index];
        if self.publish {
            let (acting, refusal) = act_token(repo, self.token, self.source);
            if let Some(refusal) = refusal {
                return review(format!("{display}: error — {refusal}"), display);
            }
            return graded_fix(|| act(repo, base.as_deref(), Act::Submit(acting.as_deref())), display, self.attended);
        }
        graded_fix(|| act(repo, base.as_deref(), Act::Prepare), display, self.attended)
    }
}

/// What is done to an item: its fix branch prepared, or its PR opened with the token that acts on it.
enum Act<'t> {
    Prepare,
    Submit(Option<&'t str>),
}

/// Acts on the items of a fix on several workers, each with the parts it built.
struct OnWorkers<'a, W> {
    acting: Acting<'a>,
    workers: W,
}

impl<W: FixWorkers> SweepItems for OnWorkers<'_, W> {
    type Verdict = W::Verdict;
    type Worker = Result<W::Worker, String>;

    fn worker(&self) -> Result<W::Worker, String> {
        self.workers.worker()
    }

    fn outcome(&self, worker: &mut Result<W::Worker, String>, index: usize) -> FixOutcome<W::Verdict> {
        let worker = match worker {
            Ok(worker) => worker,
            Err(why) => return review(format!("{}: error — {why}", self.acting.labels[index]), &self.acting.labels[index]),
        };
        let workers = &self.workers;
        self.acting.outcome(index, |repo, token, source| workers.act_token(token, source, repo), |repo, base, act| match act {
            Act::Prepare => workers.prepare_fix(worker, repo, base),
            Act::Submit(token) => workers.submit_fix_pr(worker, repo, token, base),
        })
    }
}
