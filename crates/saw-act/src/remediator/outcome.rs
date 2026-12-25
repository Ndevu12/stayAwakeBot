//! One repository's outcome, its board tag, and how a run's outcomes close it.

use super::services::{AmendResult, FixVerdict};

/// The operator's remaining work for one repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grade {
    Done,
    /// Nothing confirmed is left, and something suspicious is there to look at.
    Suspicious,
    HistoryRemains,
    NeedsReview,
}

/// How a fix run ends: clean, with history still carrying what was cleared, or needing review.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixStatus {
    Clean,
    Findings,
    Incomplete,
}

/// One repository's result, graded where the failure is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixOutcome<V> {
    pub summary: String,
    pub grade: Grade,
    pub acted: bool,
    pub repository: String,
    pub verdict: Option<V>,
}

impl<V> FixOutcome<V> {
    /// Tell whether a person has to look at it.
    pub fn needs_review(&self) -> bool {
        self.grade == Grade::NeedsReview
    }
}

/// An outcome a person has to look at.
pub fn review<V>(summary: String, repository: &str) -> FixOutcome<V> {
    FixOutcome { summary, grade: Grade::NeedsReview, acted: false, repository: repository.to_string(), verdict: None }
}

/// One repository's fix graded from its verdict, needing review on an error or no verdict.
pub fn graded_fix<V: FixVerdict>(run: impl FnOnce() -> Result<Option<V>, String>, display: &str, attended: bool) -> FixOutcome<V> {
    match run() {
        Err(error) => review(format!("{display}: error — {error}"), display),
        Ok(None) => review(format!("{display}: error — the run returned no verdict"), display),
        Ok(Some(verdict)) => FixOutcome {
            summary: verdict.render(attended),
            grade: verdict.grade(),
            acted: verdict.acted(),
            repository: display.to_string(),
            verdict: Some(verdict),
        },
    }
}

/// Run one repository's operation, its error written into the outcome.
pub fn safe(run: impl FnOnce() -> Result<String, String>, display: &str) -> String {
    run().unwrap_or_else(|error| format!("{display}: error — {error}"))
}

/// One repository's amend, needing review when the act asks for it or failed.
pub fn amend_outcome<V, A: AmendResult>(run: impl FnOnce() -> Result<A, String>, display: &str) -> FixOutcome<V> {
    match run() {
        Err(error) => review(format!("{display}: error — {error}"), ""),
        Ok(done) => FixOutcome {
            summary: done.line(),
            grade: if done.needs_review() { Grade::NeedsReview } else { Grade::Done },
            acted: false,
            repository: String::new(),
            verdict: None,
        },
    }
}

/// The board tag for one repository's fix, read from its grade.
pub fn fix_tag<V>(outcome: &FixOutcome<V>) -> &'static str {
    match outcome.grade {
        Grade::NeedsReview => "[review  ]",
        Grade::HistoryRemains => "[history ]",
        Grade::Suspicious => "[suspect ]",
        Grade::Done if outcome.acted => "[cleaned ]",
        Grade::Done => "[clean   ]",
    }
}

/// The board tag for one repository's amend.
pub fn amend_tag<V>(outcome: &FixOutcome<V>) -> &'static str {
    if outcome.needs_review() { "[review  ]" } else { "[fixed   ]" }
}

/// The closing line of a fix run, counted from each repository's grade.
pub fn fix_tally<V>(outcomes: &[FixOutcome<V>]) -> String {
    let review = outcomes.iter().filter(|outcome| outcome.grade == Grade::NeedsReview).count();
    let history = outcomes.iter().filter(|outcome| outcome.grade == Grade::HistoryRemains).count();
    let suspicious = outcomes.iter().filter(|outcome| outcome.grade == Grade::Suspicious).count();
    let count = outcomes.len();
    let mut parts = vec![format!("\nProcessed {count} repositor{}", if count == 1 { "y" } else { "ies" })];
    if review > 0 {
        parts.push(format!("{review} need review"));
    }
    if history > 0 {
        parts.push(format!("{history} still carry it in their history"));
    }
    if suspicious > 0 {
        parts.push(format!("{suspicious} with only suspicious findings left"));
    }
    parts.join("; ") + "."
}

/// How a fix run ends, from each repository's grade.
pub fn fix_status<V>(outcomes: &[FixOutcome<V>]) -> FixStatus {
    if outcomes.iter().any(|outcome| outcome.grade == Grade::NeedsReview) {
        FixStatus::Incomplete
    } else if outcomes.iter().any(|outcome| outcome.grade == Grade::HistoryRemains) {
        FixStatus::Findings
    } else {
        FixStatus::Clean
    }
}
