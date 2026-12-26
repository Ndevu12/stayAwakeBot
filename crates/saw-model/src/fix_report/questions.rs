//! What amend's core asks an injected resolver about the findings and deliveries it does not act on
//! itself, and the answers it takes back.

use saw_utils::encodings::surrogate_text::SurrogateText;

/// Delete the path from history.
pub const REMOVE: &str = "remove";
/// Put a clean earlier version back in place of the payload.
pub const RESTORE: &str = "restore";
/// Put operator-supplied content in place of the payload.
pub const SUPPLY: &str = "supply";
/// Leave the file, delivery or package untouched.
pub const KEEP: &str = "keep";
/// Remove the chosen files or the package as they were added.
pub const TAKE_OUT: &str = "take-out";
/// No answer was given, it is asked again.
pub const UNANSWERED: &str = "unanswered";

/// One finding put to the operator, with where it came from and a clean version to restore, if any.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UncertainItem {
    pub path: SurrogateText,
    pub category: String,
    pub signature_id: String,
    pub description: String,
    /// The file's own bytes, the caller renders them safely.
    pub preview: Vec<u8>,
    /// The short id of the commit that added this file beside a payload, or empty.
    pub introduced_by: String,
    /// The confirmed paths from that commit saw is already removing.
    pub arrived_with_removed: Vec<String>,
    pub confirmed: bool,
    /// The `(mode, object id)` of an earlier clean version saw can put back.
    pub restore_candidate: Option<(String, String)>,
    /// The short id of the commit that clean version comes from.
    pub restore_source: String,
    /// Whether the operator may keep the file with a clean version, not only remove it.
    pub keep_content: bool,
    /// Whether git could not read what a commit added.
    pub origin_unread: bool,
    /// The full id `introduced_by` abbreviates, or empty.
    pub commit: String,
    /// The full id `restore_source` abbreviates, or empty.
    pub restore_commit: String,
}

/// The operator's answer for one finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolution {
    /// `REMOVE`, `RESTORE`, `SUPPLY` or `KEEP`.
    pub action: String,
    /// The `(mode, object id)` entry to put back for `RESTORE`.
    pub restore: Option<(String, String)>,
    /// The replacement bytes for `SUPPLY`.
    pub supply: Option<Vec<u8>>,
}

impl Default for Resolution {
    fn default() -> Self {
        Resolution { action: KEEP.into(), restore: None, supply: None }
    }
}

/// One file a delivery commit added, with the blob it added.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ArrivedFile {
    pub path: SurrogateText,
    pub blob: String,
}

/// One commit that delivered a payload saw removes, and the files it added with no finding of their
/// own.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeliveryQuestion {
    pub commit: String,
    pub date: SurrogateText,
    pub subject: SurrogateText,
    /// The confirmed paths saw removes from this commit.
    pub removing: Vec<SurrogateText>,
    /// The files put to the operator.
    pub files: Vec<ArrivedFile>,
    /// The files only named.
    pub changed: Vec<String>,
    /// Whether the question comes from an earlier run's record.
    pub recorded: bool,
    /// The ids the commit has had after each history rewrite.
    pub known_as: Vec<String>,
    /// Each counted file with how many other files of the project mention it.
    pub named_by: Vec<(SurrogateText, usize)>,
}

impl DeliveryQuestion {
    /// List every id this delivery commit has had.
    pub fn forms(&self) -> Vec<String> {
        std::iter::once(self.commit.clone()).chain(self.known_as.iter().cloned()).collect()
    }
}

/// The operator's answer for one delivery: `TAKE_OUT` the chosen paths, `KEEP` every file, or
/// `UNANSWERED`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryAnswer {
    pub action: String,
    pub chosen: Vec<SurrogateText>,
}

impl Default for DeliveryAnswer {
    fn default() -> Self {
        DeliveryAnswer { action: UNANSWERED.into(), chosen: Vec::new() }
    }
}

/// One known-malicious package the project declares, and the manifests removing it can rewrite.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DependencyQuestion {
    pub name: String,
    pub versions: Vec<String>,
    pub declared_in: Vec<String>,
    /// Each manifest that can be rewritten exactly, with the text removing the package leaves.
    pub proposed: Vec<(String, String)>,
}

/// The operator's answer for one known-malicious package: `TAKE_OUT`, `KEEP` or `UNANSWERED`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyAnswer {
    pub action: String,
}

impl Default for DependencyAnswer {
    fn default() -> Self {
        DependencyAnswer { action: UNANSWERED.into() }
    }
}

/// One question the core puts to the resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Question {
    Finding(UncertainItem),
    Delivery(DeliveryQuestion),
    Dependency(DependencyQuestion),
}

/// The resolver's answer to one question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Finding(Resolution),
    Delivery(DeliveryAnswer),
    Dependency(DependencyAnswer),
}

/// Answers the core's questions, none means nothing is asked.
pub trait Resolver {
    /// Answer one question.
    fn resolve(&mut self, question: &Question) -> Answer;
}
