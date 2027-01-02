//! The `investigation` document: what `saw investigate` found about a compromised GitHub account.

use serde::{Deserialize, Serialize};

pub use super::evidence_manifest::UnlistedAccount;

/// The whole investigation: every repository's state, the spread, the entry, what is at risk and the indicators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Investigation {
    pub generated_at: String,
    pub saw_version: String,
    /// The sha256 of the evidence manifest the investigation read.
    pub evidence_manifest_sha256: String,
    pub accounts: Vec<String>,
    /// The accounts whose repositories could not be listed, none of which the investigation covers.
    #[serde(default)]
    pub unlisted_accounts: Vec<UnlistedAccount>,
    pub repositories: Vec<RepositoryInvestigation>,
    pub bursts: Vec<ForcePushBurst>,
    pub entry: Option<Entry>,
    pub at_risk: Vec<AtRisk>,
    pub indicators: Vec<Indicator>,
}

/// What one repository holds and what its push log shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryInvestigation {
    pub account: String,
    pub name: String,
    pub state: RepositoryState,
    pub payload_blobs: Vec<StoredPayload>,
    /// The stored blobs only a heuristic finding names, none of it a weakness.
    pub review_blobs: Vec<StoredPayload>,
    pub carrying_commits: Vec<CarryingCommit>,
    pub refs: Vec<RefState>,
    pub events: Vec<PushEvent>,
    pub unretrievable: Vec<String>,
    /// The carried blobs the repository stores that no ref reaches.
    pub unreachable_blobs: Vec<String>,
    /// The carried blobs whose arriving push cannot be named.
    pub unknown_arrivals: Vec<UnknownArrival>,
    /// The stored versions the engine could not read.
    pub unread_versions: u64,
    /// Why the repository could not be checked, None when it was.
    pub not_checked: Option<String>,
    /// Why part of the repository could not be read, beside the worse state the rest proves.
    pub partly_read: Option<String>,
    pub push_log_from: Option<String>,
}

/// Where a repository stands now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryState {
    InfectedNow,
    TracesAtTip,
    CompromisedHistory,
    ResidueOnly,
    Review,
    /// Its evidence is missing or unreadable.
    NotChecked,
    Clean,
}

/// A stored blob the engine judged a payload or a worm's trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredPayload {
    pub blob: String,
    pub signature_ids: Vec<String>,
    pub confirmed: bool,
    pub paths: Vec<String>,
    /// Its size, None when its content could not be read.
    pub bytes: Option<u64>,
}

/// A commit that brought one or more such blobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CarryingCommit {
    pub commit: String,
    pub author: String,
    pub author_time: String,
    pub committer_time: String,
    pub blobs: Vec<String>,
    pub forged_merge: bool,
}

/// A carried blob whose arriving push cannot be named, and the time it was there by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnknownArrival {
    pub blob: String,
    pub reason: UnknownArrivalReason,
    /// The partly read push's time, or the push log's first time.
    pub by: Option<String>,
    pub reference: String,
    /// The commit that held it then.
    pub commit: String,
    /// The ref holding it that the push log does not show receiving it.
    pub place: Option<String>,
}

/// Why a blob's arriving push cannot be named.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownArrivalReason {
    /// The first push that holds it could not be fully read.
    PushPartlyRead,
    /// Part of its repository's copy that could have brought it first could not be read.
    CopyPartlyRead,
    /// It was there before GitHub's push log begins.
    BeforeTheLog,
    /// A logged push started from a commit holding it, and no earlier logged push brought it.
    BeforeAPush,
    /// A ref holds it that the push log does not show receiving it.
    OutsideTheLog,
    /// More than one push the log gives the same time could have brought it first.
    PushesAtTheSameTime,
}

/// A ref whose tip or history carries such a blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefState {
    pub reference: String,
    pub commit: String,
    pub tip_blobs: Vec<String>,
    pub history_carries: bool,
}

/// One push from GitHub's push log and what it did to the repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushEvent {
    pub time: String,
    pub kind: String,
    pub actor: Option<String>,
    pub reference: String,
    pub before: String,
    pub after: String,
    pub brought_commits: Vec<String>,
    pub first_arrival_of: Vec<String>,
    /// The earliest commit the push brought that carried one of its first arrivals.
    pub first_carrying_commit: Option<String>,
    pub new_payload: bool,
    pub before_tip_carries: Option<bool>,
    pub after_tip_carries: Option<bool>,
    pub unknown: Option<String>,
    pub effect: PushEffect,
}

/// What a push did to the infection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushEffect {
    None,
    RemovedFromTip,
    NewContentViaMerge,
    NewPayload,
    NewCarrierEditsOnly,
    RePushed,
    DeletedInfectedBranch,
}

/// Three or more force-pushes by one account within two minutes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForcePushBurst {
    pub actor: String,
    pub start: String,
    pub count: u32,
    pub targets: Vec<String>,
    /// The pushes of the burst that removed infected content from a tip.
    pub removed: u32,
    /// The pushes of the burst that pushed existing infected content again.
    pub pushed_again: u32,
    /// The pushes of the burst that brought new infected content.
    pub brought_new: u32,
}

/// The first push that brought infected content into any repository investigated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub account: String,
    pub repository: String,
    pub time: String,
    pub actor: Option<String>,
    pub reference: String,
    /// The earliest carrying commit the push brought.
    pub commit: String,
    /// The tip the push left.
    pub pushed_as: String,
    pub blobs: Vec<String>,
    pub how: PushEffect,
    /// Why the push that brought it cannot be named, None when it is.
    pub unknown: Option<UnknownArrivalReason>,
}

/// A repository at risk and the plain reasons it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtRisk {
    pub account: String,
    pub repository: String,
    pub reasons: Vec<String>,
}

/// One indicator of compromise, where it was seen and the signatures that judged it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Indicator {
    pub kind: IndicatorKind,
    pub value: String,
    pub first_seen: Option<String>,
    pub repositories: Vec<String>,
    pub signature_ids: Vec<String>,
}

/// What an indicator's value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndicatorKind {
    FileSha256,
    GitBlob,
    Commit,
    Actor,
    Url,
    Domain,
    FileName,
}
