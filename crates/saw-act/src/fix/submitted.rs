//! The verdict of a fix sent to a repository's GitHub origin as one rolling pull request, or of the
//! issue filed when nothing could be fixed.

use saw_model::finding::Finding;
use saw_model::fix_report::submit_result::{SubmitKind, SubmitResult};

use super::build_parts::{BuiltFix, Stopped};
use super::prepare::{ReviewText, blocked_by, left, signing_note, still_infected, suspicious_only, verdict};
use super::still_stored::only_the_checkout_opens;
use super::submodules_of_the_base::is_in_a_submodule;
use super::verdict::{BaseFix, BaseState, FixVerdict};
use crate::pull_request::{IssueRequest, ProposedChange, Submission, file_dedup_issue, reconcile_partial_label, submit_change_pr};

/// Writes what a submitted fix sends and says: the pull request's body, the issue, and the outcome line.
pub trait PullRequestText {
    /// The pull request's body for a prepared fix.
    fn body(&self, slug: &str, fix: &BuiltFix) -> String;
    /// The issue filed for confirmed findings no pull request covers.
    fn issue(&self, owner: &str, name: &str, findings: &[Finding]) -> IssueRequest;
    /// The submission's outcome line, with the fix branches passed over.
    fn submitted(&self, result: &SubmitResult, slug: &str, base: &str, partial: bool, branch: &str) -> String;
}

/// The words a submitted fix is told with.
pub struct SubmitWords<'a> {
    pub review: &'a dyn ReviewText,
    pub pull_request: &'a dyn PullRequestText,
}

/// Runs one step of a submission while the operator is shown its label.
pub type ShowStep<'a> = &'a dyn Fn(&str, &mut dyn FnMut());

/// The verdict on one repository's fix sent to its GitHub origin for a pull request, each step to GitHub shown.
pub fn submitted_verdict(slug: &str, built: Result<BuiltFix, Stopped>, words: &SubmitWords<'_>, submission: &Submission<'_>, show: ShowStep<'_>) -> FixVerdict {
    let fix = match built {
        Ok(fix) => fix,
        Err(stop) => return verdict(slug, BaseFix { base: stop.base.clone(), ..BaseFix::new(stop.state, &format!("{slug}: {}", stop.text)) }, &stop.checkout, Vec::new(), words.review),
    };
    let (owner, name) = slug.split_once('/').unwrap_or((slug, ""));
    let review = left(&fix, words.review);
    if fix.changed_nothing() {
        return nothing_fixable(slug, &fix, words, submission, review, show);
    }
    let partial = fix.partial();
    let title = if partial { "security: PARTIAL auto-remediation — manual review required" } else { "security: auto-remediate worm indicators" };
    let body = words.pull_request.body(slug, &fix);
    let issue = words.pull_request.issue(owner, name, &fix.findings);
    let change = ProposedChange { slug, base: &fix.base, branch: &fix.branch, title, body: &body, issue: Some(&issue) };
    let send = || {
        let result = submit_change_pr(submission, &change);
        let number = result.number.filter(|_| matches!(result.kind, SubmitKind::PullRequest | SubmitKind::ForkPullRequest)).and_then(|number| i64::try_from(number).ok());
        if let Some(number) = number {
            reconcile_partial_label(submission.fetch, owner, name, number, partial, submission.token);
        }
        (result, number)
    };
    let mut sent = None;
    show(&format!("opening PR for {slug}…"), &mut || sent = Some(send()));
    let (result, number) = sent.unwrap_or_else(send);
    let state = match number {
        None => BaseState::PrFailed,
        Some(_) if partial => BaseState::Partial,
        Some(_) => BaseState::PrOpened,
    };
    let summary = words.pull_request.submitted(&result, slug, &fix.base, partial, &fix.branch)
        + &signing_note(&fix)
        + &words.review.computed(&fix.computed)
        + &words.review.manual(&fix.manual)
        + &words.review.suspicious(&fix.suspicious);
    let (remediation, cause) = remediation_of(&result);
    let base_fix = BaseFix {
        base: fix.base.clone(),
        branch: fix.branch.clone(),
        pull_request: number,
        published: true,
        remediation,
        cause,
        pull_request_url: if number.is_some() { result.url.clone() } else { String::new() },
        still_infected: still_infected(&fix),
        ..BaseFix::new(state, &summary)
    };
    verdict(slug, base_fix, &fix.checkout, review, words.review)
}

/// The verdict when nothing was fixable: heuristic findings only, or confirmed ones, those on the base filed in an issue.
fn nothing_fixable(slug: &str, fix: &BuiltFix, words: &SubmitWords<'_>, submission: &Submission<'_>, review: Vec<String>, show: ShowStep<'_>) -> FixVerdict {
    let blocked = blocked_by(&fix.manual);
    if fix.manual.is_empty() {
        let base_fix = BaseFix { base: fix.base.clone(), published: true, blocked_by: blocked, ..BaseFix::new(BaseState::SuspiciousOnly, &suspicious_only(slug, fix, words.review)) };
        return verdict(slug, base_fix, &fix.checkout, review, words.review);
    }
    let (owner, name) = slug.split_once('/').unwrap_or((slug, ""));
    let file = || file_dedup_issue(submission.fetch, owner, name, &words.pull_request.issue(owner, name, &fix.findings), submission.token);
    let found_on_base = !fix.manual.iter().all(|entry| only_the_checkout_opens(entry) || is_in_a_submodule(entry));
    let mut filed = None;
    if found_on_base {
        show(&format!("filing manual-review issue for {slug}…"), &mut || filed = Some(file()));
    }
    let issue = if found_on_base { filed.unwrap_or_else(file) } else { None };
    let note = issue.as_deref().map(|issue| format!("; {issue}")).unwrap_or_default();
    let summary = format!(
        "{slug}: ABORTED — nothing auto-fixable; {} confirmed finding(s) need manual review{note}{}{}",
        fix.manual.len(),
        words.review.manual(&fix.manual),
        words.review.suspicious(&fix.suspicious)
    );
    let (remediation, cause) = match issue {
        Some(_) => ("issue", "needs-manual-review"),
        None if found_on_base => ("failed", "issue-not-filed"),
        None => ("failed", "needs-manual-review"),
    };
    let base_fix = BaseFix { base: fix.base.clone(), published: true, remediation: remediation.into(), cause: cause.into(), blocked_by: blocked, ..BaseFix::new(BaseState::Manual, &summary) };
    verdict(slug, base_fix, &fix.checkout, review, words.review)
}

/// Name what a submission came to and why.
fn remediation_of(result: &SubmitResult) -> (String, String) {
    let unknown = |reason: &Option<String>| reason.clone().unwrap_or_else(|| "unknown".into());
    match result.kind {
        SubmitKind::PullRequest if result.number.is_some() => ("pr".into(), String::new()),
        SubmitKind::ForkPullRequest if result.number.is_some() => ("fork-pr".into(), String::new()),
        SubmitKind::Floor => {
            let reached = if result.patch_path.is_some() { "patch" } else if result.issue_note.is_some() { "issue" } else { "failed" };
            (reached.into(), unknown(&result.push_reason))
        }
        SubmitKind::PullRequestNotCreated | SubmitKind::ForkPullRequestNotCreated => ("failed".into(), unknown(&result.pr_reason)),
        SubmitKind::PullRequest => ("failed".into(), "pr".into()),
        SubmitKind::ForkPullRequest => ("failed".into(), "fork-pr".into()),
        SubmitKind::ForkNotReady => ("failed".into(), "fork-not-ready".into()),
    }
}
