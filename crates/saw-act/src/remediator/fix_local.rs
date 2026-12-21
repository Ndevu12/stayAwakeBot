//! `saw fix` over local repositories: prepare a fix branch for each, or open its PR with `--pr`.

use std::path::PathBuf;

use super::outcome::{FixOutcome, graded_fix, review};
use super::services::{FixServices, Progress};
use super::sweep::{run_fix_sweep, run_in_order};
use super::targets::{bases_for, item_label, local_patterns, named_but_absent, shown_from_home};

/// Fix the local repositories the paths name, one outcome per repository and base, `workers` at a
/// time, asking the operator when `has_resolver` and a single item is fixed.
pub fn fix_local<S>(services: &S, progress: &dyn Progress, paths: &[String], publish: bool, branches: &[String], workers: usize, has_resolver: bool) -> Vec<FixOutcome<S::Verdict>>
where
    S: FixServices + Sync,
    S::Verdict: Send,
{
    let (items, mut refused) = gathered(services, progress, paths, publish, branches, has_resolver);
    if let Some(items) = items {
        progress.start(items.labels.len());
        refused.extend(run_fix_sweep(&items.labels, &|index, spin| items.outcome(index, spin), progress, workers));
    }
    refused
}

/// Fix the local repositories the paths name in order on this thread, for services one thread holds.
pub fn fix_local_in_order<S: FixServices>(services: &S, progress: &dyn Progress, paths: &[String], publish: bool, branches: &[String], has_resolver: bool) -> Vec<FixOutcome<S::Verdict>> {
    let (items, mut refused) = gathered(services, progress, paths, publish, branches, has_resolver);
    if let Some(items) = items {
        progress.start(items.labels.len());
        refused.extend(run_in_order(&items.labels, &|index, spin| items.outcome(index, spin), progress));
    }
    refused
}

/// The repositories and bases a run fixes, and what each one's fix is given.
struct Items<'a, S> {
    services: &'a S,
    items: Vec<(PathBuf, Option<String>)>,
    labels: Vec<String>,
    publish: bool,
    asking: bool,
    attended: bool,
    token: Option<String>,
    source: Option<String>,
}

impl<S: FixServices> Items<'_, S> {
    /// Fix one item, graded from its verdict.
    fn outcome(&self, index: usize, spin: bool) -> FixOutcome<S::Verdict> {
        let (repo, base) = &self.items[index];
        let display = &self.labels[index];
        let spin = spin && !self.asking;
        if self.publish {
            let (acting, refusal) = self.services.act_token(self.token.as_deref(), self.source.as_deref(), repo);
            if let Some(refusal) = refusal {
                return review(format!("{display}: error — {refusal}"), display);
            }
            return graded_fix(|| self.services.submit_fix_pr(repo, acting.as_deref(), base.as_deref(), spin, self.asking), display, self.attended);
        }
        graded_fix(|| self.services.prepare_fix(repo, base.as_deref(), spin, self.asking), display, self.attended)
    }
}

/// Find the items a run fixes, saying each refusal, or None when there are none.
fn gathered<'a, S: FixServices>(services: &'a S, progress: &dyn Progress, paths: &[String], publish: bool, branches: &[String], has_resolver: bool) -> (Option<Items<'a, S>>, Vec<FixOutcome<S::Verdict>>) {
    let home = services.home();
    let missing = named_but_absent(paths, &home);
    if !missing.is_empty() {
        progress.line(&format!("error: no such path: {}", missing.join(", ")));
        return (None, Vec::new());
    }
    let patterns = local_patterns(paths, true, || services.enclosing_repo_root(), || services.bare_run_targets());
    let repos = services.local_repos(&patterns, true);
    if repos.is_empty() {
        progress.line(&services.no_repository_in(&patterns));
        return (None, Vec::new());
    }
    let (mut token, mut source) = (None, None);
    if publish {
        (token, source) = services.resolve_token();
        if let Some(refusal) = services.preflight(token.as_deref()) {
            progress.line(&refusal);
            return (None, Vec::new());
        }
    }
    let mut items: Vec<(PathBuf, Option<String>)> = Vec::new();
    let mut refused = Vec::new();
    for repo in &repos {
        let display = shown_from_home(repo, &home);
        let (bases, missing) = bases_for(branches, |name| services.ref_exists(repo, name));
        for name in missing {
            let line = format!("{display}: error — no branch '{name}'. Check the name, or omit --branch to fix the repository default.");
            progress.line(&format!("      → {line}"));
            refused.push(review(line, &display));
        }
        items.extend(bases.into_iter().map(|base| (repo.clone(), base)));
    }
    if items.is_empty() {
        return (None, refused);
    }
    let verb = if publish { "Opening PRs for" } else { "Preparing fixes for" };
    progress.line(&format!("{verb} {} target{}…", items.len(), if items.len() == 1 { "" } else { "s" }));
    let asking = has_resolver && items.len() == 1;
    let attended = services.attended();
    let labels: Vec<String> = items.iter().map(|(repo, base)| item_label(&shown_from_home(repo, &home), base.as_deref())).collect();
    (Some(Items { services, items, labels, publish, asking, attended, token, source }), refused)
}
