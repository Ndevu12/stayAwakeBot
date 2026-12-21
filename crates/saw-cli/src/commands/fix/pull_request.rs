//! What `saw fix --pr` is given: the GitHub sign-in, the refusal when there is none, and the fix sent
//! to a repository's GitHub origin through the network.

use std::path::{Path, PathBuf};

use saw_act::fix::{FixParts, FixVerdict, SubmitWords, build_fix, submitted_verdict};
use saw_act::pull_request::{GitPublisher, Submission};
use saw_git::remote::GithubToken;
use saw_platform::clock;
use saw_platform::env::{Environment, process_environment};
use saw_platform::network::github::sign_in::no_credential_hint;
use saw_platform::network::{self, Request};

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

/// Say why fix pull requests cannot be opened with no sign-in, or nothing when there is a token.
pub fn open_fix_pull_requests_refusal(token: Option<&str>, environment: &Environment) -> Option<String> {
    if token.is_some_and(|token| !token.is_empty()) {
        return None;
    }
    Some(format!("{}\nSign in with an account that can push to the repository and open pull requests.", no_credential_hint("opening fix pull requests", environment)))
}

/// Build one repository's fix and send it to its GitHub origin. Gives the verdict.
pub fn submitted(parts: &FixParts<'_>, repo: &Path, slug: &str, token: Option<&str>, base: Option<&str>) -> FixVerdict {
    let entries = process_environment();
    let transport = |request: &Request| network::fetch(request, &entries);
    let github_token = token.map(|token| GithubToken::new(token.to_string()));
    let publisher = GitPublisher { git: parts.git, scratch: parts.scratch, repo, token: github_token.as_ref() };
    let patches_dir = PathBuf::from(PATCHES_DIR);
    let submission = Submission { fetch: &transport, publisher: &publisher, token, patches_dir: &patches_dir };
    let words = SubmitWords { review: &ReportedReview, pull_request: &ReportedPullRequest };
    submitted_verdict(slug, build_fix(parts, repo, base), &words, &submission)
}
