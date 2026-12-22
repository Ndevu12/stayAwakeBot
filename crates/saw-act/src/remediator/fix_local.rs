//! `saw fix` over local repositories: prepare a fix branch for each, or open its PR with `--pr`.

use std::path::PathBuf;

use super::outcome::{FixOutcome, graded_fix, review};
use super::services::{FixServices, Progress};
use super::sweep::run_fix_sweep;
use super::targets::{bases_for, item_label, local_patterns, named_but_absent, shown_from_home};

/// Fix the local repositories the paths name, one outcome per repository and base, asking the
/// operator when `has_resolver` and a single item is fixed.
pub fn fix_local<S>(
    services: &S,
    progress: &dyn Progress,
    paths: &[String],
    publish: bool,
    branches: &[String],
    workers: usize,
    has_resolver: bool,
) -> Vec<FixOutcome<S::Verdict>>
where
    S: FixServices,
{
    let home = services.home();
    let missing = named_but_absent(paths, &home);
    if !missing.is_empty() {
        progress.line(&format!("error: no such path: {}", missing.join(", ")));
        return Vec::new();
    }
    let patterns = local_patterns(paths, true, || services.enclosing_repo_root(), || services.bare_run_targets());
    let repos = services.local_repos(&patterns, true);
    if repos.is_empty() {
        progress.line(&services.no_repository_in(&patterns));
        return Vec::new();
    }
    let (mut token, mut source) = (None, None);
    if publish {
        (token, source) = services.resolve_token();
        if let Some(refusal) = services.preflight(token.as_deref()) {
            progress.line(&refusal);
            return Vec::new();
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
        return refused;
    }
    let verb = if publish { "Opening PRs for" } else { "Preparing fixes for" };
    progress.line(&format!("{verb} {} target{}…", items.len(), if items.len() == 1 { "" } else { "s" }));
    let asking = has_resolver && items.len() == 1;
    let attended = services.attended();
    let labels: Vec<String> = items.iter().map(|(repo, base)| item_label(&shown_from_home(repo, &home), base.as_deref())).collect();
    let make_outcome = |index: usize, spin: bool| {
        let (repo, base) = &items[index];
        let display = &labels[index];
        let spin = spin && !asking;
        if publish {
            let (acting, refusal) = services.act_token(token.as_deref(), source.as_deref(), repo);
            if let Some(refusal) = refusal {
                return review(format!("{display}: error — {refusal}"), display);
            }
            return graded_fix(|| services.submit_fix_pr(repo, acting.as_deref(), base.as_deref(), spin, asking), display, attended);
        }
        graded_fix(|| services.prepare_fix(repo, base.as_deref(), spin, asking), display, attended)
    };
    services.open_all(&items);
    progress.start(items.len());
    refused.extend(run_fix_sweep(&labels, &make_outcome, progress, workers.min(labels.len())));
    refused
}
