//! `saw fix amend` over the repositories the operator names: each one's past commits replaced and its branches force-updated.

use std::path::{Path, PathBuf};

use saw_platform::network::github::sign_in::TokenSource;
use saw_platform::network::github::slug::invalid_slugs;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::outcome::{FixOutcome, amend_outcome};
use super::services::{AmendResult, FixServices, Progress};
use super::sweep::run_fix_sweep;
use super::targets::{local_patterns, named_but_absent};

/// What an amend is given beyond a fix's services: its sign-in check, how it names a repository and the amend itself.
pub trait AmendServices: FixServices {
    type Amended: AmendResult;
    /// Why the token may not replace infected commits, None when it may.
    fn amend_preflight(&self, token: Option<&str>) -> Option<String>;
    /// The sentence that says no repository was found in the patterns.
    fn no_repository_to_amend(&self, patterns: &[SurrogateText]) -> String;
    /// A repository's name: its folder with the home written `~`.
    fn display(&self, repo: &Path) -> String;
    /// The operator's own GitHub session, for when a GitHub App's token cannot name itself.
    fn identity_fallback(&self) -> Option<String>;
    /// Replace the repository's past commits that carry the payload and force-update its branches, asking the operator when `ask`.
    fn amend_repository(&self, repo: &Path, display: &str, token: Option<&str>, identity_fallback: Option<&str>, ask: bool) -> Result<Self::Amended, String>;
}

/// Amend the local repositories the paths name, else the one the operator stands in, one outcome each, in order.
pub fn amend_local<S: AmendServices>(services: &S, progress: &dyn Progress, paths: &[SurrogateText], has_resolver: bool) -> Vec<FixOutcome<S::Verdict>> {
    let missing = named_but_absent(paths, &services.home());
    if !missing.is_empty() {
        progress.line(&format!("error: no such path: {}", missing.join(", ")));
        return Vec::new();
    }
    let patterns = local_patterns(paths, false, || services.enclosing_repo_root(), Vec::new);
    let outside: Vec<SurrogateText> = patterns.iter().filter(|pattern| services.local_repos(std::slice::from_ref(pattern), false).is_empty()).cloned().collect();
    let repos: Vec<PathBuf> = services.local_repos(&patterns, false);
    if !outside.is_empty() || repos.is_empty() {
        progress.line(&services.no_repository_to_amend(if outside.is_empty() { &patterns } else { &outside }));
        return Vec::new();
    }
    let (token, source) = services.resolve_token();
    if let Some(refusal) = services.amend_preflight(token.as_deref()) {
        progress.line(&refusal);
        return Vec::new();
    }
    progress.line(&format!("Amending {} repositor{}…", repos.len(), if repos.len() == 1 { "y" } else { "ies" }));
    let identity_fallback = if source.as_deref() == Some(TokenSource::GithubApp.as_str()) { services.identity_fallback() } else { None };
    let asking = has_resolver && repos.len() == 1;
    let labels: Vec<String> = repos.iter().map(|repo| services.display(repo)).collect();
    progress.start(labels.len());
    run_fix_sweep(
        &labels,
        &|index, _spin| {
            let repo = &repos[index];
            let (acting, refusal) = services.act_token(token.as_deref(), source.as_deref(), repo);
            let acting = if refusal.is_some() { None } else { acting };
            amend_outcome(|| services.amend_repository(repo, &labels[index], acting.as_deref(), identity_fallback.as_deref(), asking), &labels[index])
        },
        progress,
    )
}

/// Why `saw fix amend --remote` cannot start with these repositories, None when each names one.
pub fn amend_remote_refusal(slugs: &[String]) -> Option<String> {
    let bad = invalid_slugs(slugs);
    if !bad.is_empty() {
        return Some(format!("error: --remote targets must be owner/repo slugs; got [{}]", bad.iter().map(|slug| quoted(slug)).collect::<Vec<_>>().join(", ")));
    }
    if slugs.is_empty() {
        return Some("error: name the GitHub repository to amend: `saw fix amend --remote owner/repo`. Nothing was changed.".into());
    }
    None
}

/// A text in quotes as main lists it: single quotes, double when it holds a single quote and no double.
fn quoted(text: &str) -> String {
    let double = text.contains('\'') && !text.contains('"');
    let mark = if double { '"' } else { '\'' };
    let mut out = String::from(mark);
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\'' if !double => out.push_str("\\'"),
            _ => out.push(ch),
        }
    }
    out.push(mark);
    out
}
