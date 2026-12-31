//! The plain words each report uses for a repository's state, a push's effect, a push's kind and an id.

use saw_model::documents::investigation::{IndicatorKind, PushEffect, RepositoryInvestigation, RepositoryState};
use saw_utils::json::writing::{Style, to_string};

/// The characters of a commit or blob id a sentence shows.
pub const SHORT_ID: usize = 12;

/// Give a repository's state in plain words.
pub fn state_words(state: RepositoryState) -> &'static str {
    match state {
        RepositoryState::InfectedNow => "infected now: a branch tip holds a payload",
        RepositoryState::TracesAtTip => "traces of a known worm at a branch tip, with no payload",
        RepositoryState::CompromisedHistory => "compromised history: a payload is in a branch's past commits, not at its tip",
        RepositoryState::ResidueOnly => "residue only: pull request refs or overwritten commits hold it",
        RepositoryState::Review => "needs review: a finding the engine did not confirm",
        RepositoryState::Clean => "clean",
    }
}

/// Give what a push did to the infection in plain words, empty when it did nothing.
pub fn effect_words(effect: PushEffect) -> &'static str {
    match effect {
        PushEffect::None => "",
        PushEffect::RemovedFromTip => "removed the infected content from the branch tip",
        PushEffect::NewContentViaMerge => "first logged arrival of infected content, through a merge or a new branch; it may copy an older push the log no longer holds",
        PushEffect::NewPayload => "brought a new payload: the pushing machine is infected",
        PushEffect::NewCarrierEditsOnly => "brought new infected edits with no payload: an infected machine, or a rebase or merge of infected code",
        PushEffect::RePushed => "pushed infected commits again, as a rebase or sync does",
        PushEffect::DeletedInfectedBranch => "deleted an infected branch",
    }
}

/// Give an effect's name in the documents' own spelling.
pub fn effect_name(effect: PushEffect) -> String {
    name_written(to_string(&effect, Style::LINE).ok())
}

/// Give the verb phrase for what a GitHub push kind did.
pub fn push_kind_words(kind: &str) -> String {
    match kind {
        "push" => "pushed to".to_string(),
        "force_push" => "force-pushed".to_string(),
        "branch_creation" => "created the branch".to_string(),
        "branch_deletion" => "deleted the branch".to_string(),
        "pr_merge" => "merged a pull request into".to_string(),
        "merge_queue_merge" => "merged through the merge queue into".to_string(),
        other => format!("made a {} push to", other.replace('_', " ")),
    }
}

/// Give an indicator kind's name in the documents' own spelling.
pub fn indicator_kind_name(kind: IndicatorKind) -> String {
    name_written(to_string(&kind, Style::LINE).ok())
}

/// Give what an indicator's value is, in plain words.
pub fn indicator_kind_words(kind: IndicatorKind) -> &'static str {
    match kind {
        IndicatorKind::FileSha256 => "The SHA-256 of a payload file",
        IndicatorKind::GitBlob => "The git blob id of a payload file",
        IndicatorKind::Commit => "A commit that carried a payload",
        IndicatorKind::Actor => "A GitHub account that pushed infected content",
        IndicatorKind::Url => "A URL a payload reaches",
        IndicatorKind::Domain => "A domain a payload reaches",
        IndicatorKind::FileName => "The name of a payload file",
    }
}

/// Give a count and the noun it counts, the plural after any count but one.
pub fn counted(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// Give the first characters of an id a sentence shows.
pub fn short_id(id: &str) -> String {
    id.chars().take(SHORT_ID).collect()
}

/// Give a repository's full name, its account and name joined by `/`.
pub fn full_name(repository: &RepositoryInvestigation) -> String {
    format!("{}/{}", repository.account, repository.name)
}

/// Give a branch's short name, its `refs/heads/` dropped.
pub fn branch_name(reference: &str) -> &str {
    reference.strip_prefix("refs/heads/").unwrap_or(reference)
}

fn name_written(written: Option<String>) -> String {
    written.map(|text| text.trim_matches('"').to_string()).unwrap_or_default()
}
