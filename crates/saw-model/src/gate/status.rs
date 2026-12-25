//! A repository's SAW Guard gate as `saw guard check` grades it: found or not, its pin, whether it
//! is current, how it is configured and whether the branch requires it.

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::{plain, PLAIN_LIMIT};

/// How a `uses:` reference pins the action: to a commit, to an exact release tag, or to a name
/// that can move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pin {
    Sha,
    Tag,
    Floating,
}

impl Pin {
    /// Name the pin for the JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            Pin::Sha => "sha",
            Pin::Tag => "tag",
            Pin::Floating => "floating",
        }
    }
}

/// How a found SAW Guard gate is configured: ignored inputs, whether a finding leaves the run, the
/// scanning job's write access, and what is decided only at run time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GateConfig {
    pub ignored_inputs: Vec<String>,
    pub reports_nothing: bool,
    pub standing_write: bool,
    pub report_only: bool,
    pub unresolved: Vec<String>,
    pub write_unstated: bool,
}

impl GateConfig {
    /// Tell whether the configuration weakens the gate.
    pub fn degraded(&self) -> bool {
        !self.ignored_inputs.is_empty() || self.reports_nothing || self.standing_write
    }

    /// Tell whether part of the configuration cannot be read from the workflow.
    pub fn unknown(&self) -> bool {
        !self.unresolved.is_empty() || self.write_unstated
    }

    /// Tell whether the workflow needs rewriting to deliver a finding without standing write access.
    pub fn needs_rewriting(&self) -> bool {
        self.reports_nothing || self.standing_write
    }
}

/// The SAW Guard step that answers whether a repository is gated: where it sits, its reference and
/// pin, and the scanner version its `version:` input pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundGate {
    pub workflow: SurrogateText,
    pub job: String,
    pub action_ref: String,
    pub pin: Pin,
    pub pinned_scanner: Option<String>,
}

/// Whether a pin is current against the latest release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreshnessState {
    Fresh,
    Behind,
    Floating,
    Unknown,
}

/// How a pin compares with the latest release, with the release's tag and the detail shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Freshness {
    pub state: FreshnessState,
    pub latest_tag: Option<String>,
    pub detail: String,
}

impl Freshness {
    /// Build a grade from its state, the latest release's tag and the detail.
    pub fn new(state: FreshnessState, latest_tag: Option<&str>, detail: &str) -> Freshness {
        Freshness { state, latest_tag: latest_tag.map(String::from), detail: detail.to_string() }
    }
}

/// One SAW Guard step, with its action and its scanner compared with their latest releases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GradedStep {
    pub gate: FoundGate,
    pub fresh: Freshness,
    pub scanner: Freshness,
}

impl GradedStep {
    /// Tell whether the step runs an outdated action or scanner.
    pub fn behind(&self) -> bool {
        [&self.fresh, &self.scanner].iter().any(|grade| grade.state == FreshnessState::Behind)
    }

    /// Give why a pin of the step could not be compared, none when each was.
    pub fn why_not_compared(&self) -> Option<&str> {
        [&self.fresh, &self.scanner].into_iter().find(|grade| grade.state == FreshnessState::Unknown).map(|grade| grade.detail.as_str())
    }
}

/// How a gate that is not the SAW Guard action runs the scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mechanism {
    LocalAction,
    SawRun,
}

/// A workflow or action file of a repository that could not be read, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadFile {
    pub path: SurrogateText,
    pub why: String,
}

impl UnreadFile {
    /// Say that the file could not be read, and why.
    pub fn said(&self) -> String {
        format!("{} could not be read: {}", plain(&self.path, PLAIN_LIMIT), self.why)
    }
}

/// Why it is not known whether a branch requires the gate's check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequirementUnread {
    /// No sign-in to read the branch's rules with.
    NotSignedIn,
    /// The rules could not be read.
    Failed(String),
}

/// What `saw guard check` established about one repository.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuardStatus {
    pub present: bool,
    /// Whether every workflow that runs the scanner starts on neither a pull request nor a push.
    pub scans_no_change: bool,
    /// The SAW Guard step that gates changes to the repository.
    pub gate: Option<GradedStep>,
    /// The repository's other SAW Guard steps, each kind once.
    pub other_steps: Vec<GradedStep>,
    pub required: Option<bool>,
    pub requirement_unread: Option<RequirementUnread>,
    pub protected_by: String,
    pub branch: Option<String>,
    pub error: Option<String>,
    pub mechanism: Option<Mechanism>,
    pub gate_file: Option<SurrogateText>,
    pub no_ci: bool,
    pub config: Option<GateConfig>,
    /// The workflows and local actions that could not be read.
    pub unread: Vec<UnreadFile>,
    /// The workflows whose YAML could not be read.
    pub not_parsed: Vec<SurrogateText>,
}

impl GuardStatus {
    /// A repository that could not be checked, and why.
    pub fn failed(error: String) -> GuardStatus {
        GuardStatus { error: Some(error), ..GuardStatus::default() }
    }

    /// Give every SAW Guard step, the gate first.
    pub fn steps(&self) -> impl Iterator<Item = &GradedStep> {
        self.gate.iter().chain(&self.other_steps)
    }

    /// Tell whether a pin of a step, the action's or the scanner's, could not be compared with its latest release.
    pub fn not_compared(&self) -> bool {
        self.why_not_compared().is_some()
    }

    /// Give why a pin of a step could not be compared, none when each was.
    pub fn why_not_compared(&self) -> Option<&str> {
        self.steps().find_map(GradedStep::why_not_compared)
    }

    /// Tell whether a workflow, a local action or the branch's rules could not be read.
    pub fn not_read(&self) -> bool {
        !self.unread.is_empty() || matches!(self.requirement_unread, Some(RequirementUnread::Failed(_)))
    }

    /// Tell whether something known is wrong: a step not SHA-pinned or outdated, or the gate losing its findings, scanning no change or not required.
    pub fn needs_attention(&self) -> bool {
        let weakened = self.config.as_ref().is_some_and(|config| !config.ignored_inputs.is_empty() || config.standing_write || config.reports_nothing && config.report_only);
        let outdated_or_unpinned = self.gate.is_none() || self.steps().any(|step| step.gate.pin != Pin::Sha || step.behind());
        outdated_or_unpinned || weakened || self.scans_no_change || self.required == Some(false)
    }

    /// Tell whether the gate passes verification: present, compared with the latest releases, and nothing known wrong with it.
    pub fn healthy(&self) -> bool {
        self.present && !self.needs_attention() && !self.not_compared() && !self.not_read()
    }
}
