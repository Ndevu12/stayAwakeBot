//! What `saw fix --pr` is given: the GitHub sign-in, the refusal when there is none, and the fix sent
//! to a repository's GitHub origin through the network.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use saw_act::fix::{FixParts, FixVerdict, SubmitWords, act_on, open_fix, submitted_verdict};
use saw_act::pull_request::{GithubPublisher, REPLACE_INFECTED_COMMITS, Submission, open_fix_pull_requests_refusal, sign_in_refusal, token_for_repository};
use saw_git::origin::default_branch;
use saw_git::remote::{GithubCloner, GithubToken, fetch_origin_branch};
use saw_platform::clock;
use saw_platform::env::{Environment, process_environment};
use saw_platform::network::github::app_installation::{AppFailure, AppMinting};
use saw_platform::network::github::repository_installation::RepositoryInstallations;
use saw_platform::network::github::sign_in::{GH_TIME_LIMIT, GITHUB_HOST, gh_token};
use saw_platform::openssl::rs256::OpensslSigner;
use saw_platform::programs::SystemAsker;
use saw_platform::network::{self, Fetch, Request};
use saw_ui::live_output::show_spinner_while;

use super::pull_request_text::ReportedPullRequest;
use super::review_text::ReportedReview;
use crate::commands::scan::github_sign_in;

/// The folder a refused push's patch is kept in, below the folder saw runs in.
const PATCHES_DIR: &str = "sab-patches";

/// Find the GitHub sign-in, writing the lines main reports while looking. Gives the token and where it came from.
pub fn github_sign_in_lines(environment: &Environment) -> (Option<String>, Option<String>) {
    let entries = process_environment();
    let transport = |request: &Request| network::fetch(request, &entries);
    let Ok(now) = clock::now() else { return (None, None) };
    let sign_in = github_sign_in(environment, &transport, now);
    for line in &sign_in.reported {
        eprintln!("{line}");
    }
    (sign_in.token, sign_in.source.map(|source| source.as_str().to_string()))
}

/// Say why fix pull requests cannot be opened with the sign-in, or nothing when it may open them.
pub fn open_fix_pull_requests_check(token: Option<&str>, environment: &Environment) -> Option<String> {
    let entries = process_environment();
    let transport = |request: &Request| network::fetch(request, &entries);
    open_fix_pull_requests_refusal(&transport, token, environment)
}

/// Say why the sign-in cannot replace infected commits on GitHub, or nothing when it may.
pub fn replace_infected_commits_check(token: Option<&str>, environment: &Environment) -> Option<String> {
    let entries = process_environment();
    let transport = |request: &Request| network::fetch(request, &entries);
    sign_in_refusal(&transport, token, environment, &REPLACE_INFECTED_COMMITS)
}

/// Give the token to act on one repository with, and why none can reach it.
pub fn repository_token(token: Option<&str>, source: Option<&str>, slug: Option<&str>, environment: &Environment) -> (Option<String>, Option<String>) {
    let entries = process_environment();
    let transport = |request: &Request| network::fetch(request, &entries);
    let signer = OpensslSigner::found(environment, None);
    let now_seconds = clock::now().map_or(0, |now| i64::try_from(now.utc_microseconds / 1_000_000).unwrap_or_default());
    let app = AppMinting { env: environment, fetch: &transport, signer: &signer, now_seconds };
    static INSTALLATIONS: OnceLock<RepositoryInstallations> = OnceLock::new();
    let mint_for = |slug: &str| INSTALLATIONS.get_or_init(RepositoryInstallations::default).token_for(&app, slug).map_err(|failure| match failure {
        AppFailure::Unavailable(why) | AppFailure::Unexpected(why) => why,
    });
    let gh_fallback = || gh_token(environment, &SystemAsker { timeout: GH_TIME_LIMIT }, GITHUB_HOST);
    token_for_repository(token, source, slug, &mint_for, &gh_fallback)
}

/// Send the fix of a repository saw cloned to its GitHub origin, on its default branch. Gives the verdict.
pub fn submitted_from_a_clone(transport: Fetch<'_>, parts: &FixParts<'_>, clone: &Path, slug: &str, token: Option<&str>, spin: bool) -> FixVerdict {
    submitted(transport, &FixParts { cloned_by_saw: true, ..*parts }, clone, slug, token, None, spin)
}

/// Refresh the origin's copy of the base, build one repository's fix on it and send it to its GitHub origin, a spinner over
/// each step when `spin`. Gives the verdict.
pub fn submitted(transport: Fetch<'_>, parts: &FixParts<'_>, repo: &Path, slug: &str, token: Option<&str>, base: Option<&str>, spin: bool) -> FixVerdict {
    let wanted = base.map_or_else(|| default_branch(parts.git, repo), str::to_string);
    let cloner = GithubCloner::new(parts.git, token.map(|token| GithubToken::new(token.to_string())));
    let fetched = fetch_origin_branch(parts.git, parts.scratch, repo, &wanted, Some(&cloner));
    let publisher = GithubPublisher::new(parts.git, parts.scratch, repo, token);
    let patches_dir = PathBuf::from(PATCHES_DIR);
    let submission = Submission { fetch: transport, publisher: &publisher, token, patches_dir: &patches_dir };
    let words = SubmitWords { review: &ReportedReview, pull_request: &ReportedPullRequest };
    let ready = show_spinner_while(&format!("scanning {slug}…"), &mut std::io::stderr(), spin, || {
        open_fix(parts, repo, base).map(|fix| {
            let scan = parts.reads.planned(&fix.planned(), &repo.display().to_string());
            (fix, scan)
        })
    });
    let built = show_spinner_while(&format!("fixing {slug}…"), &mut std::io::stderr(), spin, || ready.and_then(|(fix, scan)| act_on(parts, fix, scan)));
    let show = |label: &str, work: &mut dyn FnMut()| show_spinner_while(label, &mut std::io::stderr(), spin, work);
    let mut verdict = submitted_verdict(slug, built, &words, &submission, &show);
    verdict.base_fix.fetched(slug, fetched);
    verdict
}
