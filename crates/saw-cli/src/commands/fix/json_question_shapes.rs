//! The JSON objects `saw fix --ask=jsonl` writes for each question, their fields in the order a reader sees them.

use saw_model::fix_report::questions::{DeliveryQuestion, DependencyQuestion};
use serde::Serialize;

/// The schema version of the questions `--ask=jsonl` writes.
pub const FIX_ASK_SCHEMA_VERSION: u32 = 1;

/// One question with its id, as one line.
#[derive(Serialize)]
pub struct AskEvent<'a, Q: Serialize> {
    pub event: &'static str,
    pub schema_version: u32,
    pub id: &'a str,
    pub question: Q,
}

impl<'a, Q: Serialize> AskEvent<'a, Q> {
    /// Wrap a question under its id.
    pub fn new(id: &'a str, question: Q) -> Self {
        AskEvent { event: "ask", schema_version: FIX_ASK_SCHEMA_VERSION, id, question }
    }
}

/// One file a delivery added, with how many other files mention it where that was counted.
#[derive(Serialize)]
pub struct DeliveredFile {
    pub path: String,
    pub blob: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub named_by: Option<usize>,
}

/// The files one delivery commit added beside a payload saw removes.
#[derive(Serialize)]
pub struct DeliveryAsked {
    pub kind: &'static str,
    pub commit: String,
    pub known_as: Vec<String>,
    pub date: String,
    pub subject: String,
    pub recorded: bool,
    pub removing: Vec<String>,
    pub files: Vec<DeliveredFile>,
    pub changed: Vec<String>,
}

/// One manifest declaring the package, with the text removing it leaves where that can be computed.
#[derive(Serialize)]
pub struct DeclaringManifest {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proposed: Option<String>,
}

/// One known-malicious package the project declares.
#[derive(Serialize)]
pub struct PackageAsked {
    pub kind: &'static str,
    pub name: String,
    pub versions: Vec<String>,
    pub manifests: Vec<DeclaringManifest>,
}

/// Shape a delivery question.
pub fn delivery_asked(question: &DeliveryQuestion) -> DeliveryAsked {
    let named_by = |path: &str| question.named_by.iter().find(|(named, _)| named == path).map(|(_, count)| *count);
    let files = question
        .files
        .iter()
        .map(|file| {
            let path = file.path.with_surrogates_replaced();
            DeliveredFile { named_by: named_by(&path), path, blob: file.blob.clone() }
        })
        .collect();
    DeliveryAsked {
        kind: "delivery",
        commit: question.commit.clone(),
        known_as: question.known_as.clone(),
        date: question.date.with_surrogates_replaced(),
        subject: question.subject.with_surrogates_replaced(),
        recorded: question.recorded,
        removing: question.removing.iter().map(|path| path.with_surrogates_replaced()).collect(),
        files,
        changed: question.changed.clone(),
    }
}

/// Shape a package question.
pub fn package_asked(question: &DependencyQuestion) -> PackageAsked {
    let proposed = |path: &str| question.proposed.iter().find(|(manifest, _)| manifest == path).map(|(_, text)| text.clone());
    PackageAsked {
        kind: "package",
        name: question.name.clone(),
        versions: question.versions.clone(),
        manifests: question.declared_in.iter().map(|path| DeclaringManifest { path: path.clone(), proposed: proposed(path) }).collect(),
    }
}
