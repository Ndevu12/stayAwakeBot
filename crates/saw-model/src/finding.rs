//! What saw found: one detection, how serious it is, how sure saw is, and what saw does about it.

use serde::ser::{SerializeStruct, Serializer};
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

/// One detection. Written as main writes it: `path` and `evidence` from their exact forms when
/// they hold them, so each lone surrogate is written as main's JSON library writes it.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub signature_id: String,
    pub category: String,
    pub severity: Severity,
    pub path: String,
    /// The path as main holds it, when it names a file whose name is not UTF-8: each such byte kept
    /// as the lone surrogate main keeps it as, where `path` shows U+FFFD. None when `path` is exact.
    #[serde(skip)]
    pub exact_path: Option<SurrogateText>,
    pub description: String,
    pub remediation: Remediation,
    pub line: Option<u64>,
    pub evidence: Option<String>,
    /// The evidence as main holds it, when it quotes text that holds a lone surrogate: each kept,
    /// where `evidence` shows U+FFFD. None when `evidence` is exact.
    #[serde(skip)]
    pub exact_evidence: Option<SurrogateText>,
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
    #[serde(default, deserialize_with = "present")]
    pub went_in: Option<Option<WentIn>>,
    /// Set by `saw govern` on a finding the folder already had before an update.
    #[serde(default)]
    pub pre_existing: Option<bool>,
}

impl Finding {
    /// Set the path from its text as main holds it. Takes the text, which may hold lone surrogates.
    pub fn set_path(&mut self, path: &SurrogateText) {
        self.path = path.with_surrogates_replaced();
        self.exact_path = path.view().has_surrogate().then(|| path.clone());
    }

    /// Set the evidence from its text as main holds it. Takes the text, which may hold lone
    /// surrogates.
    pub fn set_evidence(&mut self, evidence: &SurrogateText) {
        self.evidence = Some(evidence.with_surrogates_replaced());
        self.exact_evidence = evidence.view().has_surrogate().then(|| evidence.clone());
    }
}

impl Serialize for Finding {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Finding {
            signature_id,
            category,
            severity,
            path,
            exact_path,
            description,
            remediation,
            line,
            evidence,
            exact_evidence,
            vector,
            confidence,
            related_paths,
            payload_paths,
            commit_sha,
            refs,
            composed_evidence,
            advisory_only,
            fix_advice,
            fixed_version,
            dependency_state,
            fix_command,
            package,
            package_name,
            reference,
            also_reads,
            went_in,
            pre_existing,
        } = self;
        let fields = 24 + usize::from(went_in.is_some()) + usize::from(pre_existing.is_some());
        let mut written = serializer.serialize_struct("Finding", fields)?;
        written.serialize_field("signature_id", signature_id)?;
        written.serialize_field("category", category)?;
        written.serialize_field("severity", severity)?;
        match exact_path {
            Some(exact) => written.serialize_field("path", exact)?,
            None => written.serialize_field("path", path)?,
        }
        written.serialize_field("description", description)?;
        written.serialize_field("remediation", remediation)?;
        written.serialize_field("line", line)?;
        match exact_evidence {
            Some(exact) => written.serialize_field("evidence", &Some(exact))?,
            None => written.serialize_field("evidence", evidence)?,
        }
        written.serialize_field("vector", vector)?;
        written.serialize_field("confidence", confidence)?;
        written.serialize_field("related_paths", related_paths)?;
        written.serialize_field("payload_paths", payload_paths)?;
        written.serialize_field("commit_sha", commit_sha)?;
        written.serialize_field("refs", refs)?;
        written.serialize_field("composed_evidence", composed_evidence)?;
        written.serialize_field("advisory_only", advisory_only)?;
        written.serialize_field("fix_advice", fix_advice)?;
        written.serialize_field("fixed_version", fixed_version)?;
        written.serialize_field("dependency_state", dependency_state)?;
        written.serialize_field("fix_command", fix_command)?;
        written.serialize_field("package", package)?;
        written.serialize_field("package_name", package_name)?;
        written.serialize_field("reference", reference)?;
        written.serialize_field("also_reads", also_reads)?;
        match went_in {
            Some(went_in) => written.serialize_field("went_in", went_in)?,
            None => written.skip_field("went_in")?,
        }
        match pre_existing {
            Some(pre_existing) => written.serialize_field("pre_existing", pre_existing)?,
            None => written.skip_field("pre_existing")?,
        }
        written.end()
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
