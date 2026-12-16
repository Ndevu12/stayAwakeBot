//! The audit's terminal report: what it shows, in order, each text already made safe to print.

/// What the report's first line says about what was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadlineKind {
    /// Nothing was found and everything was checked.
    AllClear,
    /// Nothing was found, but not everything was checked.
    NotCovered,
    /// Findings were counted.
    Counted,
}

/// How the rotation verdict line is marked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationMark {
    Safe,
    Unknown,
    Unsafe,
}

/// One item the report lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportItem {
    /// The rank the item is shown at, which picks its icon and colour.
    pub rank: String,
    pub title: String,
    pub detail: String,
    pub fix: String,
    /// The command to run, shown verbatim.
    pub command: Option<String>,
    pub reference: Option<String>,
}

/// One group of findings, worst first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportGroup {
    pub heading: &'static str,
    pub note: &'static str,
    pub rank: &'static str,
    pub items: Vec<ReportItem>,
}

/// The incident note the findings call for: a numbered response, or points to keep in mind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentNote {
    pub head: String,
    pub steps: Vec<String>,
    pub numbered: bool,
}

/// The whole report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditReport {
    pub headline: String,
    pub headline_kind: HeadlineKind,
    pub rotation_mark: RotationMark,
    pub rotation_sentence: String,
    /// What is not known about the start-up surface, with what resolves it.
    pub unverified_surface: Vec<ReportItem>,
    pub incident: Option<IncidentNote>,
    /// What this run did not check.
    pub not_checked: Vec<ReportItem>,
    pub groups: Vec<ReportGroup>,
    pub scope_notes: Vec<String>,
}
