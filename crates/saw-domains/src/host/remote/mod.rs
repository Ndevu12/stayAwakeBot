//! The branch-protection check: whether a repository's default branch is protected and requires
//! the SAW Guard gate before a change merges. It reads GitHub with a token.

pub mod branch_protection;
pub mod github_reads;

use crate::host::models::{HygieneIssue, WORM_GATE_UNCHECKED_ID};

pub use branch_protection::BranchProtection;
pub use github_reads::Fetch;

/// The gate's name, shown to the operator.
pub const SAW_GUARD_NAME: &str = "SAW Guard";

/// One workflow job that runs the SAW Guard gate, and the status-check context it reports under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateJob {
    pub workflow: String,
    pub job: String,
}

/// What reading a repository's workflows for the SAW Guard gate found: the job that runs it, none
/// when no workflow runs it, or the cause when the workflows could not be read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GateProbe {
    pub gate: Option<GateJob>,
    pub cause: Option<String>,
}

/// Reads a repository's workflows for the SAW Guard gate. Takes the repository's `OWNER/NAME` and
/// the token.
pub type ProbeGate<'a> = &'a dyn Fn(&str, Option<&str>) -> GateProbe;

/// Turn the cause of a failed read into the message the operator reads. Takes the repository, the
/// cause, and how many seconds to wait when GitHub said. Returns the message.
pub fn read_error(slug: &str, cause: &str, retry_after: Option<i64>) -> String {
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
/// repository's `OWNER/NAME`, the token, the branch, the fetch GitHub is read through and the
/// workflow probe. Returns the findings: none without a repository, and a finding that the
/// requirement was not checked for a name that is not `OWNER/NAME` or a missing token.
pub fn check_branch_protection(slug: Option<&str>, token: Option<&str>, branch: &str, fetch: Fetch<'_>, probe_gate: ProbeGate<'_>) -> Vec<HygieneIssue> {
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
    let probe = probe_gate(slug, Some(token));
    if let Some(cause) = &probe.cause {
        let why = format!("{slug}@{branch} is protected {}, but its workflows could not be read ({})", protection.held_by(), read_error(slug, cause, None));
        return vec![requirement_unchecked(slug, branch, &why, &format!("Run `saw audit --repo {slug}` again once GitHub can be read."))];
    }
    if let Some(gate) = &probe.gate {
        if contexts.contains(&gate.job) {
            return Vec::new();
        }
        return vec![HygieneIssue::new(
            "saw-guard-not-required",
            "warning",
            &format!("The {SAW_GUARD_NAME} gate (“{}”) is not a required status check on {slug}@{branch}", gate.job),
            &format!(
                "The repo runs {SAW_GUARD_NAME} ({}) and {slug}@{branch} is protected {}, but that does not require its “{}” check — an infected PR can still merge.",
                gate.workflow,
                protection.held_by(),
                gate.job
            ),
            &format!("Add “{}” to the required status checks of {}.", gate.job, protection.settings_named()),
        )];
    }
    if !contexts.iter().any(|context| names_the_gate(context)) {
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
