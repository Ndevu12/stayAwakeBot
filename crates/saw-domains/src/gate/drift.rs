//! Keeps one tracking issue per repository whose gate is missing or behind: opened or refreshed
//! while it is, closed once the repository is protected and current again.

use saw_model::gate::{DriftOutcome, DriftState, Freshness, FreshnessState, GradedStep, GuardStatus, IssueAction, IssueNumber};
use saw_platform::network::github::issues::{add_issue_comment, list_open_issues, open_issue, update_issue};
use saw_platform::network::github::{failure_line, Fetch, ReadFailure};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::{code, PLAIN_LIMIT};

use super::constants::{SAW_GUARD_ACTION, SAW_GUARD_NAME};

/// The label of the tracking issue.
pub const DRIFT_LABEL: &str = "saw-guard-drift";
/// The title of the tracking issue.
pub const DRIFT_TITLE: &str = "SAW Guard protection needs attention";
/// The label and title the issue had under the gate's earlier name.
const EARLIER_DRIFT: (&str, &str) = ("worm-guard-drift", "Worm-guard protection needs attention");

const ISSUES_UNREAD: &str = "GitHub refused its list of open issues";

/// Write untrusted text as Markdown inline code.
fn shown_as_code(text: &str) -> String {
    code(&SurrogateText::from(text), PLAIN_LIMIT)
}

/// Say how a step has fallen behind, naming the action pin, the scanner version, or both.
fn behind_reason(step: &GradedStep, named: &str) -> String {
    let latest = |grade: &Freshness| shown_as_code(grade.latest_tag.as_deref().unwrap_or("unknown"));
    let mut reasons = Vec::new();
    if step.fresh.state == FreshnessState::Behind {
        let pinned: String = step.gate.action_ref.chars().take(12).collect();
        reasons.push(format!("its action pin {} trails the latest {SAW_GUARD_NAME} release **{}**", shown_as_code(&format!("{SAW_GUARD_ACTION}@{pinned}\u{2026}")), latest(&step.fresh)));
    }
    if step.scanner.state == FreshnessState::Behind {
        let current = step.gate.pinned_scanner.as_deref().unwrap_or("unknown");
        reasons.push(format!("it scans with saw **{}**, behind the latest release **{}**", shown_as_code(current), latest(&step.scanner)));
    }
    format!("The {named} is out of date: {} \u{2014} it is running an out-of-date detection engine.", reasons.join("; and "))
}

/// The most steps an issue names one by one.
const MOST_STEPS_NAMED: usize = 20;

/// The issue's lead for the steps that have fallen behind, the gate first, none when each is current.
fn behind_reasons(status: &GuardStatus) -> Option<String> {
    let gate = status.gate.iter().filter(|gate| gate.behind()).map(|gate| behind_reason(gate, &format!("{SAW_GUARD_NAME} gate ({})", code(&gate.gate.workflow, PLAIN_LIMIT))));
    let others = status.other_steps.iter().filter(|step| step.behind());
    let others = others.map(|step| behind_reason(step, &format!("{SAW_GUARD_NAME} step of job {} in {}", shown_as_code(&step.gate.job), code(&step.gate.workflow, PLAIN_LIMIT))));
    let mut reasons: Vec<String> = gate.chain(others).collect();
    let unnamed = reasons.len().saturating_sub(MOST_STEPS_NAMED);
    reasons.truncate(MOST_STEPS_NAMED);
    match unnamed {
        0 => {}
        1 => reasons.push("One more step is out of date.".to_string()),
        more => reasons.push(format!("{more} more steps are out of date.")),
    }
    (!reasons.is_empty()).then(|| reasons.join(" "))
}

/// Map a check's status to the drift state, with the issue's lead sentence for a deficiency.
pub fn classify(status: &GuardStatus) -> (DriftState, String) {
    if let Some(error) = &status.error {
        return (DriftState::Error, error.clone());
    }
    if !status.present {
        if status.no_ci {
            return (DriftState::NoCi, "This repository has no CI workflows, so nothing scans merges for supply-chain worm indicators \u{2014} it is **unprotected**.".to_string());
        }
        return (DriftState::NoGate, "This repository has no SAW Guard gate, so infected merges are not blocked \u{2014} it is **unprotected**.".to_string());
    }
    if let Some(reasons) = behind_reasons(status) {
        return (DriftState::Behind, reasons);
    }
    if let Some(file) = status.unread.first() {
        return (DriftState::Error, file.said());
    }
    if status.gate.is_none() {
        return (DriftState::NotSawGuard, String::new());
    }
    if let Some(why) = status.why_not_compared() {
        return (DriftState::Unknown, why.to_string());
    }
    match status.gate.as_ref().map(|gate| gate.fresh.state) {
        Some(FreshnessState::Fresh) => (DriftState::Fresh, String::new()),
        Some(FreshnessState::Floating) => (DriftState::Floating, String::new()),
        _ => (DriftState::Unknown, String::new()),
    }
}

/// The body of the tracking issue.
fn issue_body(reason: &str) -> String {
    [
        reason,
        "",
        "**Fix:** run `saw guard setup` \u{2014} it installs the gate (or bumps a stale pin) and opens a PR to review and merge.",
        "",
        "_Auto-opened by the SAW Guard drift check; it closes itself once the repo is protected and current._",
    ]
    .join("\n")
}

/// Read the number an issue gives, whatever its type, none for an answer that names none.
fn number_of(value: Option<Value>) -> Option<Value> {
    value.filter(|number| *number != Value::Null)
}

/// Where the tracking issue is kept: the fetch, the token, the repository's owner and name, and the
/// lines failed calls are reported with.
pub struct IssueTracker<'a> {
    pub fetch: Fetch<'a>,
    pub token: Option<&'a str>,
    pub owner: &'a str,
    pub name: &'a str,
    pub reported: Vec<String>,
}

impl IssueTracker<'_> {
    /// Find the open tracking issue, one opened under the gate's earlier name counted too, or why the issues could not be listed.
    fn existing(&self) -> Result<Option<Value>, ReadFailure> {
        for (label, title) in [(DRIFT_LABEL, DRIFT_TITLE), EARLIER_DRIFT] {
            let issues = list_open_issues(self.fetch, self.owner, self.name, label, self.token)?;
            if let Some(issue) = issues.iter().find(|issue| issue.get("title") == Some(Value::Text(title.to_string()))) {
                return Ok(number_of(issue.get("number")).filter(Value::is_truthy));
            }
        }
        Ok(None)
    }

    /// Change an issue's fields, telling whether GitHub took the change.
    fn updated(&mut self, number: &Value, fields: &[(&str, &str)]) -> bool {
        match update_issue(self.fetch, self.owner, self.name, &number.display_text(), fields, self.token) {
            Ok(answer) => answer != Value::Null,
            Err(failure) => {
                self.reported.push(failure_line(&failure));
                false
            }
        }
    }

    /// Open or refresh the issue for a deficient repository.
    fn file(&mut self, target: &str, state: DriftState, reason: &str) -> DriftOutcome {
        let body = issue_body(reason);
        let outcome = |action, detail: &str, issue| DriftOutcome { target: target.to_string(), state, action, detail: detail.to_string(), issue, not_compared: None, unread: None };
        let existing = match self.existing() {
            Ok(existing) => existing,
            Err(failure) => {
                self.reported.push(failure_line(&failure));
                return outcome(IssueAction::Failed, ISSUES_UNREAD, None);
            }
        };
        if let Some(number) = existing {
            if !self.updated(&number, &[("body", &body)]) {
                return outcome(IssueAction::Failed, "could not update the drift issue", Some(IssueNumber::of(&number)));
            }
            return outcome(IssueAction::Refreshed, reason, Some(IssueNumber::of(&number)));
        }
        let created = open_issue(self.fetch, self.owner, self.name, DRIFT_TITLE, &body, &[DRIFT_LABEL], self.token).unwrap_or_else(|failure| {
            self.reported.push(failure_line(&failure));
            Value::Null
        });
        match number_of(created.as_map().and_then(|_| created.get("number"))) {
            Some(number) => outcome(IssueAction::Opened, reason, Some(IssueNumber::of(&number))),
            None => outcome(IssueAction::Failed, "could not open the drift issue", None),
        }
    }

    /// Close the issue of a repository that is protected and current again.
    fn close(&mut self, target: &str, state: DriftState) -> DriftOutcome {
        let number = match self.existing() {
            Ok(Some(number)) => number,
            Ok(None) => return DriftOutcome::untouched(target, state, ""),
            Err(failure) => {
                self.reported.push(failure_line(&failure));
                return DriftOutcome { action: IssueAction::Failed, ..DriftOutcome::untouched(target, state, ISSUES_UNREAD) };
            }
        };
        if !self.updated(&number, &[("state", "closed")]) {
            return DriftOutcome { target: target.to_string(), state, action: IssueAction::Failed, detail: "could not close the drift issue".to_string(), issue: Some(IssueNumber::of(&number)), not_compared: None, unread: None };
        }
        let closing = "Repo is protected and current again \u{2014} closing automatically.";
        if let Err(failure) = add_issue_comment(self.fetch, self.owner, self.name, &number.display_text(), closing, self.token) {
            self.reported.push(failure_line(&failure));
        }
        DriftOutcome { target: target.to_string(), state, action: IssueAction::Closed, detail: String::new(), issue: Some(IssueNumber::of(&number)), not_compared: None, unread: None }
    }
}

/// Keep one repository's tracking issue in step with its check: opened or refreshed while it is
/// deficient, closed once it is protected, and left alone after a check that could not tell.
pub fn drift_one(status: &GuardStatus, target: &str, tracker: Option<&mut IssueTracker<'_>>) -> DriftOutcome {
    let outcome = kept_in_step(status, target, tracker);
    let unread = status.unread.first().filter(|_| outcome.state != DriftState::Error).map(|file| file.said());
    DriftOutcome { not_compared: status.why_not_compared().map(String::from), unread, ..outcome }
}

/// Open, refresh, close or leave a repository's tracking issue, as its check asks.
fn kept_in_step(status: &GuardStatus, target: &str, tracker: Option<&mut IssueTracker<'_>>) -> DriftOutcome {
    let (state, reason) = classify(status);
    if state.deficient() {
        return match tracker {
            Some(tracker) => tracker.file(target, state, &reason),
            None => DriftOutcome::untouched(target, state, "couldn't resolve owner/repo to file the issue"),
        };
    }
    if state.protected() {
        return match tracker {
            Some(tracker) => tracker.close(target, state),
            None => DriftOutcome::untouched(target, state, ""),
        };
    }
    DriftOutcome::untouched(target, state, &reason)
}
