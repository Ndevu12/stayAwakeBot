//! Writes what `saw guard drift` found and did for a repository, its sweep-board tag, the run's
//! closing count, and the JSON document of every repository's outcome.

use saw_model::documents::guard_drift::GuardDriftDocument;
use saw_model::gate::{DriftOutcome, DriftState, IssueAction};
use saw_ui::icons::{INFO, OK, WARNING};
use saw_utils::json::writing::{to_string, Style};

use super::{plural, Painter};

/// The schema version of the `guard-drift` document.
const GUARD_DRIFT_SCHEMA_VERSION: u32 = 1;

/// Write one repository's drift outcome, coloured when colour is on.
pub fn render_drift(outcome: &DriftOutcome, colour: bool) -> String {
    let colours = Painter { on: colour };
    let number = outcome.issue.as_ref().and_then(|issue| issue.shown.as_ref()).map(|issue| format!(" #{issue}")).unwrap_or_default();
    let verb = match outcome.action {
        IssueAction::Opened => "opened",
        IssueAction::Refreshed => "updated",
        _ => "",
    };
    let failed = if outcome.action == IssueAction::Failed { colours.warn(&format!(" \u{2014} {}{number}", outcome.detail)) } else { String::new() };
    let closed = || if outcome.action == IssueAction::Closed { colours.dim("  (closed the issue)") } else { failed.clone() };
    match outcome.state {
        DriftState::NoGate | DriftState::NoCi => {
            let head = if outcome.state == DriftState::NoGate { "UNPROTECTED \u{2014} no worm gate" } else { "UNPROTECTED \u{2014} no CI" };
            let tail = if !verb.is_empty() {
                format!(" \u{2014} {verb} protection issue{number}")
            } else if !failed.is_empty() {
                failed.clone()
            } else if !outcome.detail.is_empty() {
                format!(" ({})", outcome.detail)
            } else {
                String::new()
            };
            colours.warn(&format!("{WARNING}  {head}")) + &tail
        }
        DriftState::Behind => {
            let tail = if !verb.is_empty() {
                format!(" \u{2014} {verb} drift issue{number}")
            } else if !failed.is_empty() || outcome.detail.is_empty() {
                failed.clone()
            } else {
                format!(" ({})", outcome.detail)
            };
            let compared = outcome.not_compared.as_ref().map(|why| colours.dim(&format!(" \u{b7} not compared in full: {why}"))).unwrap_or_default();
            let unread = outcome.unread.as_ref().map(|why| colours.dim(&format!(" \u{b7} {why}"))).unwrap_or_default();
            colours.warn(&format!("{WARNING}  pin behind")) + &tail + &compared + &unread
        }
        DriftState::Fresh | DriftState::Floating => colours.ok(&format!("{OK} gated \u{b7} pin {}", outcome.state.as_str())) + &closed(),
        DriftState::NotSawGuard => {
            colours.ok(&format!("{OK} gated")) + &colours.dim(" \u{2014} not the pinned SAW Guard action; release freshness not tracked") + &closed()
        }
        DriftState::Unknown => {
            let detail = if outcome.detail.is_empty() { String::new() } else { format!(" \u{2014} {}", outcome.detail) };
            colours.dim(&format!("{INFO} freshness unknown")) + &detail
        }
        DriftState::Error => {
            let detail = if outcome.detail.is_empty() { "drift check failed" } else { &outcome.detail };
            colours.warn(&format!("{WARNING}  {detail}"))
        }
    }
}

/// Name a repository's tag and detail on the sweep board.
pub fn drift_board_tag(outcome: &DriftOutcome) -> (&'static str, &'static str) {
    let tag = match outcome.state {
        DriftState::Error => return ("[error   ]", "check failed"),
        DriftState::Unknown => "[unknown ]",
        DriftState::Behind => "[stale   ]",
        DriftState::NoGate => "[no gate ]",
        DriftState::NoCi => "[no ci   ]",
        _ if outcome.action == IssueAction::Failed => "[failed  ]",
        _ => "[ok      ]",
    };
    (tag, if outcome.action == IssueAction::None { outcome.state.as_str() } else { outcome.action.as_str() })
}

/// What to do about an issue that has no GitHub repository to be filed in.
const FILE_IT_BY_NAME: &str = "To file an issue for a repository whose GitHub name is not known, run `saw guard drift --repo OWNER/NAME`.";

/// What to do about an issue GitHub did not let saw change.
const SIGN_IN_TO_FILE: &str = "For an issue that could not be filed, check that the repository has issues switched on and that your sign-in may change them, then run this again.";

/// Write the lines that close a drift run, counting what it found and did.
pub fn drift_summary(outcomes: &[DriftOutcome]) -> String {
    let count = |held: &dyn Fn(&DriftOutcome) -> bool| outcomes.iter().filter(|outcome| held(outcome)).count();
    let unprotected = count(&|outcome| matches!(outcome.state, DriftState::NoGate | DriftState::NoCi));
    let parts = [
        (count(&|outcome| outcome.state == DriftState::Behind), ", {} with a stale pin"),
        (count(&|outcome| outcome.action == IssueAction::Opened), ", {} issue(s) opened"),
        (count(&|outcome| outcome.action == IssueAction::Closed), ", {} closed"),
        (count(&DriftOutcome::issue_left_undone), ", {} issue(s) not filed"),
        (count(&|outcome| outcome.not_compared.is_some()), ", {} not compared with the latest release"),
        (count(&|outcome| outcome.unread.is_some()), ", {} unreadable in part"),
        (count(&|outcome| outcome.state == DriftState::Error), ", {} errored"),
    ];
    let tail: String = parts.iter().filter(|(counted, _)| *counted > 0).map(|(counted, words)| words.replace("{}", &counted.to_string())).collect();
    let mut next = String::new();
    if outcomes.iter().any(DriftOutcome::has_nowhere_to_file) {
        next += &format!("\n{FILE_IT_BY_NAME}");
    }
    if outcomes.iter().any(|outcome| outcome.action == IssueAction::Failed) {
        next += &format!("\n{SIGN_IN_TO_FILE}");
    }
    format!("\nChecked {} {}: {unprotected} UNPROTECTED{tail}.{next}", outcomes.len(), plural(outcomes.len()))
}

/// Write the `guard-drift` JSON document of every repository's outcome, indented, with its newline.
pub fn drift_document(outcomes: &[DriftOutcome]) -> String {
    let document = GuardDriftDocument { schema_version: GUARD_DRIFT_SCHEMA_VERSION, results: outcomes.iter().map(DriftOutcome::record).collect() };
    let written = to_string(&document, Style::INDENTED).unwrap_or_default();
    format!("{written}\n")
}
