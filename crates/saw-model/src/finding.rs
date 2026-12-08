//! What saw found: one detection, how serious it is, how sure saw is, and what saw does about it.

use serde::{Deserialize, Deserializer, Serialize};

/// How serious a finding is, lowest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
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

/// What saw does about a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Remediation {
    Manual,
    Recover,
    RemoveFile,
    RemoveForeignVscode,
    StripGitignoreMarkers,
    RemoveGitExecPayload,
    Report,
}

/// One detection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub signature_id: String,
    pub category: String,
    pub severity: Severity,
    pub path: String,
    pub description: String,
    pub remediation: Remediation,
    pub line: Option<u64>,
    pub evidence: Option<String>,
    pub vector: Option<String>,
    pub confidence: Confidence,
    pub related_paths: Vec<String>,
    pub payload_paths: Vec<String>,
    pub commit_sha: Option<String>,
    pub refs: Vec<String>,
    pub composed_evidence: bool,
    pub advisory_only: bool,
    pub fix_advice: Option<String>,
    pub fixed_version: Option<String>,
    pub dependency_state: Option<String>,
    pub fix_command: Option<String>,
    pub package: Option<String>,
    pub package_name: Option<String>,
    pub reference: Option<String>,
    pub also_reads: Vec<String>,
    /// When what the finding matched went in: absent on an advisory or informational finding, null
    /// when saw cannot tell.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub went_in: Option<Option<WentIn>>,
    /// Set by `saw govern` on a finding the folder already had before an update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_existing: Option<bool>,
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
