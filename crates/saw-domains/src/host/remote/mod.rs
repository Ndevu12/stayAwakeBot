//! The branch-protection check: whether a repository's default branch is protected and requires
//! the SAW Guard gate before a change merges. It reads GitHub with a token.

pub mod branch_protection;

use saw_platform::network::github::{Fetch, ReadCause};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::{PLAIN_LIMIT, plain};

use crate::gate::constants::SAW_GUARD_NAME;
use crate::gate::probe_remote_gate;
use crate::host::models::{HygieneIssue, WORM_GATE_UNCHECKED_ID};

pub use branch_protection::BranchProtection;

/// Say why a repository was not read, and how many seconds to wait when GitHub said.
pub fn read_error(slug: &str, cause: &str, retry_after: Option<i64>) -> String {
    let slug = plain(&SurrogateText::from(slug), PLAIN_LIMIT);
    match cause {
        "unauthorized" => format!("not authenticated to read {slug} — run `gh auth login` or set GH_SECURITY_TOKEN"),
        "rate_limited" => {
            let when = retry_after.map(|seconds| format!(" — retry in {seconds}s")).unwrap_or_default();
            format!("GitHub rate limit hit reading {slug}{when}")
        }
        "forbidden" => format!("can't read {slug} — is it private, or does the token lack repo scope?"),
        "network" => format!("network error reading {slug}"),
        other => format!("couldn't read {slug} ({other})"),
    }
}

fn requirement_unchecked(slug: &str, branch: &str, why: &str, remediation: &str) -> HygieneIssue {
    HygieneIssue::new(
        WORM_GATE_UNCHECKED_ID,
        "unknown",
        &format!("Whether {slug}@{branch} requires the worm gate could not be checked"),
        &format!("{why}, so whether an infected PR can merge is unknown."),
        remediation,
    )
}

fn names_the_gate(context: &str) -> bool {
    let lowered = context.to_lowercase();
    lowered.contains("worm") || lowered.contains("saw-guard") || lowered.contains("saw guard")
}

/// Check that a repository's branch is protected and requires the SAW Guard gate. Takes the
/// repository's `OWNER/NAME`, the token, the branch and the fetch GitHub is read through. Returns the findings: none without a repository, and a finding that the
/// requirement was not checked for a name that is not `OWNER/NAME` or a missing token.
pub fn check_branch_protection(slug: Option<&str>, token: Option<&str>, branch: &str, fetch: Fetch<'_>) -> Vec<HygieneIssue> {
    let Some(slug) = slug.filter(|slug| !slug.is_empty()) else { return Vec::new() };
    let (owner, name) = slug.split_once('/').unwrap_or((slug, ""));
    if owner.is_empty() || name.is_empty() {
        let why = format!("“{slug}” is not a repository name of the form OWNER/NAME");
        return vec![requirement_unchecked(slug, branch, &why, "Run `saw audit --repo OWNER/NAME` with the repository's owner and name.")];
    }
    let Some(token) = token.filter(|token| !token.is_empty()) else {
        let why = format!("No GitHub token was available to read {slug}");
        return vec![requirement_unchecked(slug, branch, &why, &format!("Run `gh auth login` or set GH_SECURITY_TOKEN, then run `saw audit --repo {slug}` again."))];
    };
    let protection = branch_protection::read(fetch, owner, name, branch, Some(token));
    let unread = |cause: ReadCause| {
        let why = format!("The branch protection of {slug}@{branch} could not be read ({})", read_error(slug, cause.as_str(), None));
        vec![requirement_unchecked(slug, branch, &why, &format!("Run `saw audit --repo {slug}` again with a sign-in that may read the repository's settings."))]
    };
    if let Some(cause) = protection.unread.filter(|_| !protection.protected()) {
        return unread(cause);
    }
    if !protection.protected() {
        return vec![HygieneIssue::new(
            "branch-unprotected",
            "warning",
            &format!("{slug}@{branch} has no branch protection"),
            "Anyone with push access can push straight to the default branch, bypassing the SAW Guard CI gate entirely.",
            "Protect the branch: require a PR review and the 'SAW Guard' status check before merging.",
        )];
    }
    let contexts = &protection.required_checks;
    let probe = probe_remote_gate(slug, Some(token), fetch);
    if let Some(cause) = probe.cause {
        let why = format!("{slug}@{branch} is protected {}, but its workflows could not be read ({})", protection.held_by(), read_error(slug, cause.as_str(), None));
        return vec![requirement_unchecked(slug, branch, &why, &format!("Run `saw audit --repo {slug}` again once GitHub can be read."))];
    }
    if let Some(file) = probe.unread.first() {
        let why = format!("{slug}@{branch} is protected {}, but {}", protection.held_by(), file.said());
        return vec![requirement_unchecked(slug, branch, &why, &format!("Run `saw audit --repo {slug}` again once GitHub can be read."))];
    }
    if let Some(gate) = &probe.gate {
        if contexts.contains(&gate.job) {
            return Vec::new();
        }
        if let Some(cause) = protection.unread {
            return unread(cause);
        }
        return vec![HygieneIssue::new(
            "saw-guard-not-required",
            "warning",
            &format!("The {SAW_GUARD_NAME} gate (“{}”) is not a required status check on {slug}@{branch}", gate.job),
            &format!(
                "The repo runs {SAW_GUARD_NAME} ({}) and {slug}@{branch} is protected {}, but that does not require its “{}” check — an infected PR can still merge.",
                gate.workflow.with_surrogates_replaced(),
                protection.held_by(),
                gate.job
            ),
            &format!("Add “{}” to the required status checks of {}.", gate.job, protection.settings_named()),
        )];
    }
    if !contexts.iter().any(|context| names_the_gate(context)) {
        if let Some(cause) = protection.unread {
            return unread(cause);
        }
        return vec![HygieneIssue::new(
            "saw-guard-not-required",
            "warning",
            &format!("SAW Guard is not a required status check on {slug}@{branch}"),
            "An infected PR/merge can be merged without the worm scan passing.",
            &format!("Add 'SAW Guard — block infected merges' to the required status checks of {}.", protection.settings_named()),
        )];
    }
    Vec::new()
}
