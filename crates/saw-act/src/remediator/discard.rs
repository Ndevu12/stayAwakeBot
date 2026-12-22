//! `saw discard` over local repositories: delete the fix branch, close the fix PR, or both.

use saw_utils::encodings::surrogate_text::SurrogateText;
use super::outcome::safe;
use super::services::{FixServices, Progress};
use super::targets::{local_patterns, named_but_absent, shown_from_home};

/// Discard what `saw fix` produced in each local repository the paths name, one line per repository.
pub fn discard_local<S: FixServices>(services: &S, progress: &dyn Progress, paths: &[SurrogateText], branch: bool, pr: bool) -> Vec<String> {
    let home = services.home();
    let missing = named_but_absent(paths, &home);
    if !missing.is_empty() {
        progress.line(&format!("error: no such path: {}", missing.join(", ")));
        return Vec::new();
    }
    let (mut token, mut source, mut pr) = (None, None, pr);
    if pr {
        (token, source) = services.resolve_token();
        if let Some(refusal) = services.preflight(token.as_deref()) {
            progress.line(&refusal);
            if !branch {
                return Vec::new();
            }
            pr = false;
        }
    }
    let patterns = local_patterns(paths, true, || services.enclosing_repo_root(), || services.bare_run_targets());
    let repos = services.local_repos(&patterns, true);
    if repos.is_empty() {
        return Vec::new();
    }
    progress.line(&format!("Discarding in {} local repositor{}…", repos.len(), if repos.len() == 1 { "y" } else { "ies" }));
    let mut outcomes = Vec::new();
    for (index, repo) in repos.iter().enumerate() {
        let display = shown_from_home(repo, &home);
        progress.line(&format!("  [{}/{}] {display}", index + 1, repos.len()));
        let (acting, refusal) = if pr { services.act_token(token.as_deref(), source.as_deref(), repo) } else { (None, None) };
        let mut parts = Vec::new();
        if branch {
            parts.push(safe(|| services.discard_branch(repo), &display));
        }
        if pr {
            parts.push(match refusal {
                Some(refusal) => format!("PR: {refusal}"),
                None => safe(|| services.discard_pr(repo, acting.as_deref()), &display),
            });
        }
        let outcome = parts.join("  ·  ");
        progress.line(&format!("      → {outcome}"));
        outcomes.push(outcome);
    }
    outcomes
}
