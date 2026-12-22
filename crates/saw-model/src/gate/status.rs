//! A repository's SAW Guard gate as `saw guard check` grades it: found or not, its pin, whether it
//! is current, how it is configured and whether the branch requires it.

use saw_utils::encodings::surrogate_text::SurrogateText;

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

/// How a gate that is not the SAW Guard action runs the scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mechanism {
    LocalAction,
    SawRun,
}

/// What `saw guard check` established about one repository.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuardStatus {
    pub present: bool,
    pub gate: Option<FoundGate>,
    pub fresh: Option<Freshness>,
    pub scanner: Option<Freshness>,
    pub required: Option<bool>,
    pub protected_by: String,
    pub branch: Option<String>,
    pub error: Option<String>,
    pub mechanism: Option<Mechanism>,
    pub gate_file: Option<SurrogateText>,
    pub no_ci: bool,
    pub config: Option<GateConfig>,
}

impl GuardStatus {
    /// A repository that could not be checked, and why.
    pub fn failed(error: String) -> GuardStatus {
        GuardStatus { error: Some(error), ..GuardStatus::default() }
    }

    /// Tell whether a pin of the gate, the action's or the scanner's, could not be compared with its latest release.
    pub fn not_compared(&self) -> bool {
        [&self.fresh, &self.scanner].into_iter().flatten().any(|grade| grade.state == FreshnessState::Unknown)
    }

    /// Tell whether the gate passes verification: present, SHA-pinned, found current, delivering its
    /// findings, and required wherever that could be read.
    pub fn healthy(&self) -> bool {
        if !self.present || !self.gate.as_ref().is_some_and(|gate| gate.pin == Pin::Sha) {
            return false;
        }
        let behind = |grade: &Option<Freshness>| grade.as_ref().is_some_and(|grade| grade.state == FreshnessState::Behind);
        if behind(&self.fresh) || behind(&self.scanner) || self.not_compared() {
            return false;
        }
        if let Some(config) = &self.config {
            if !config.ignored_inputs.is_empty() || config.standing_write {
                return false;
            }
            if config.reports_nothing && (config.report_only || self.required == Some(false)) {
                return false;
            }
        }
        self.required != Some(false)
    }
}
