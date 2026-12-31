//! What saw found: one detection, how serious it is, how sure saw is, and what saw does about it.

use std::borrow::Cow;

use serde::{Deserialize, Deserializer, Serialize};

use saw_utils::encodings::surrogate_text::SurrogateText;

/// How serious a finding is, lowest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Name the severity as a report writes it. Returns the name.
    pub fn name(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// How sure saw is of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Confirmed,
    Heuristic,
    Residue,
    Informational,
}

impl Confidence {
    /// Name the confidence as a report writes it. Returns the name.
    pub fn name(self) -> &'static str {
        match self {
            Confidence::Confirmed => "confirmed",
            Confidence::Heuristic => "heuristic",
            Confidence::Residue => "residue",
            Confidence::Informational => "informational",
        }
    }
}

/// What saw does about a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Remediation {
    Manual,
    Recover,
    RemoveFile,
    RemoveForeignVscode,
    StripVscodeSettings,
    StripGitignoreMarkers,
    RemoveGitExecPayload,
    Report,
    #[serde(rename = "Re-run the cleanup, or restore these from the stored originals and clean them by hand.")]
    RerunTheCleanup,
}

impl Remediation {
    /// Name the remediation as a report writes it. Returns the name.
    pub fn name(self) -> &'static str {
        match self {
            Remediation::Manual => "manual",
            Remediation::Recover => "recover",
            Remediation::RemoveFile => "remove-file",
            Remediation::RemoveForeignVscode => "remove-foreign-vscode",
            Remediation::StripVscodeSettings => "strip-vscode-settings",
            Remediation::StripGitignoreMarkers => "strip-gitignore-markers",
            Remediation::RemoveGitExecPayload => "remove-git-exec-payload",
            Remediation::Report => "report",
            Remediation::RerunTheCleanup => "Re-run the cleanup, or restore these from the stored originals and clean them by hand.",
        }
    }
}

/// One detection. Its path, evidence, fix advice, fixed version and package name are held as main
/// holds them, so a name that is not UTF-8 or text quoting a lone surrogate keeps each, and is
/// written as main's JSON library writes it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub signature_id: String,
    pub category: String,
    pub severity: Severity,
    pub path: SurrogateText,
    pub description: String,
    pub remediation: Remediation,
    pub line: Option<u64>,
    pub evidence: Option<SurrogateText>,
    pub vector: Option<String>,
    pub confidence: Confidence,
    pub related_paths: Vec<SurrogateText>,
    pub payload_paths: Vec<SurrogateText>,
    pub commit_sha: Option<String>,
    pub refs: Vec<String>,
    pub composed_evidence: bool,
    pub advisory_only: bool,
    pub fix_advice: Option<SurrogateText>,
    pub fixed_version: Option<SurrogateText>,
    pub dependency_state: Option<String>,
    pub fix_command: Option<String>,
    pub package: Option<String>,
    pub package_name: Option<SurrogateText>,
    pub reference: Option<String>,
    pub also_reads: Vec<SurrogateText>,
    /// Whether what saw found is its own harmless test marker.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub test: bool,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub went_in: Option<Option<WentIn>>,
    /// Whether the finding was there before: in the folder an update came to, or in the base of `saw scan --base`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_existing: Option<bool>,
    /// Whether the finding's commit is in neither the base of `saw scan --base` nor the history checked out.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub outside_checked_out_history: bool,
    /// The text a matcher matched, kept to date the finding and never written out.
    #[serde(skip)]
    pub matched_text: Option<String>,
    /// The files other than its own whose last change dates the finding, never written out.
    #[serde(skip)]
    pub dated_with: Vec<SurrogateText>,
    /// Whether the text that gave the finding is in git alone, another file having its place on disk.
    #[serde(skip)]
    pub only_in_git: bool,
}

impl Finding {
    /// Give the finding without the other files it was reached through.
    pub fn without_files_read(&self) -> Finding {
        Finding { also_reads: Vec::new(), ..self.clone() }
    }

    /// Give the path to show, each lone surrogate written as U+FFFD. Returns it.
    pub fn shown_path(&self) -> Cow<'_, str> {
        self.path.as_replaced_str()
    }

    /// Give the evidence to show, each lone surrogate written as U+FFFD. Returns it, or None when the
    /// finding has none.
    pub fn shown_evidence(&self) -> Option<Cow<'_, str>> {
        self.evidence.as_ref().map(SurrogateText::as_replaced_str)
    }
}

/// The commit something went in with, its committer date and how saw knows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WentIn {
    pub commit: String,
    pub date: String,
    pub how: String,
}

/// Read a field that is present, null or not, as `Some`. Takes the deserializer. Returns the
/// field's value inside `Some`.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(deserializer: D) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(deserializer).map(Some)
}
