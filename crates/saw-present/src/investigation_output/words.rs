//! The plain words each report uses for a repository's state, a push's effect, a push's kind and an id.

use saw_model::documents::investigation::{IndicatorKind, PushEffect, PushEvent, RepositoryInvestigation, RepositoryState, UnknownArrival, UnknownArrivalReason};
use saw_model::documents::investigation_rules::{RefKind, ref_kind};
use saw_utils::json::writing::{Style, to_string};
use saw_utils::shell_words::shell_quoted;

use super::story::{Line, value, words};

/// The characters of a commit or blob id a sentence shows.
pub const SHORT_ID: usize = 12;

/// Give a repository's state in plain words.
pub fn state_words(state: RepositoryState) -> &'static str {
    match state {
        RepositoryState::InfectedNow => "infected now: a branch or tag tip holds a payload",
        RepositoryState::TracesAtTip => "traces of a known worm at a branch or tag tip, with no payload",
        RepositoryState::CompromisedHistory => "compromised history: infected content is in the past commits of a branch or tag, not at its tip",
        RepositoryState::ResidueOnly => "residue only: infected content is held outside every branch and tag",
        RepositoryState::Review => "needs review: unconfirmed signs of infection",
        RepositoryState::NotChecked => "could not be checked: its evidence is missing or unreadable",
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

/// Give what a push did in plain words, naming the pushing machine infected only for a push or
/// force-push that brought a payload.
pub fn event_effect_words(event: &PushEvent) -> &'static str {
    if event.effect == PushEffect::NewPayload && !event.pushed_a_payload() { "brought a new payload" } else { effect_words(event.effect) }
}

/// Give an effect's name in the documents' own spelling.
pub fn effect_name(effect: PushEffect) -> String {
    name_written(to_string(&effect, Style::LINE).ok())
}

/// Give the verb phrase for what a GitHub push kind did, None for a kind not on GitHub's known list.
pub fn push_kind_words(kind: &str) -> Option<&'static str> {
    match kind {
        "push" => Some("pushed to"),
        "force_push" => Some("force-pushed"),
        "branch_creation" => Some("created the branch"),
        "branch_deletion" => Some("deleted the branch"),
        "pr_merge" => Some("merged a pull request into"),
        "merge_queue_merge" => Some("merged through the merge queue into"),
        _ => None,
    }
}

/// Give saw's verb phrase for a push's kind, or the logged kind itself in a value span.
pub fn push_kind_line(kind: &str) -> Line {
    match push_kind_words(kind) {
        Some(phrase) => vec![words(format!(" {phrase} "))],
        None => vec![words(" made a "), value(kind), words(" push to ")],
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
        IndicatorKind::Actor => "A GitHub account that pushed a payload",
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

/// Give how a blob whose arriving push cannot be named arrived, and by when.
pub fn unknown_arrival_line(arrival: &UnknownArrival) -> Line {
    let by = arrival.by.as_deref();
    let mut line = match (arrival.reason, by, arrival.place.as_deref()) {
        (UnknownArrivalReason::PushPartlyRead, Some(time), _) => vec![words("arrived at or before "), value(time), words("; the push that brought it could not be fully read")],
        (UnknownArrivalReason::PushPartlyRead, None, _) => vec![words("arrived at a time the push log does not give; the push that brought it could not be fully read")],
        (UnknownArrivalReason::CopyPartlyRead, Some(time), _) => vec![words("arrived at or before "), value(time), words("; part of the repository that could have brought it first could not be read")],
        (UnknownArrivalReason::CopyPartlyRead, None, _) => vec![words("arrived at a time the push log does not give; part of the repository that could have brought it first could not be read")],
        (UnknownArrivalReason::BeforeTheLog, Some(time), _) => vec![words("arrived before GitHub's push log begins ("), value(time), words(")")],
        (UnknownArrivalReason::BeforeTheLog, None, _) => vec![words("arrived before GitHub's push log begins")],
        (UnknownArrivalReason::BeforeAPush, Some(time), _) => vec![words("was there before "), value(time), words(", when a logged push started from a commit holding it, and no earlier logged push brought it")],
        (UnknownArrivalReason::BeforeAPush, None, _) => vec![words("was there before a logged push that started from a commit holding it, and no earlier logged push brought it")],
        (UnknownArrivalReason::OutsideTheLog, _, Some(place)) if ref_kind(place) == RefKind::PullRequest => {
            let number = place.trim_start_matches("refs/pull/").split('/').next().unwrap_or(place);
            vec![words("came through pull request "), value(number), words(", from outside the push log")]
        }
        (UnknownArrivalReason::OutsideTheLog, _, Some(place)) => {
            let short = ["refs/heads/", "refs/tags/"].iter().find_map(|folder| place.strip_prefix(folder)).unwrap_or(place);
            vec![words("sits on "), value(short), words(", which the push log never shows receiving it")]
        }
        (UnknownArrivalReason::OutsideTheLog, _, None) => vec![words("is stored where no branch or tag reaches it, and no push in the push log brought it")],
        (UnknownArrivalReason::PushesAtTheSameTime, Some(time), _) => vec![words("arrived at "), value(time), words(" in one of several pushes the push log gives that same time")],
        (UnknownArrivalReason::PushesAtTheSameTime, None, _) => vec![words("arrived in one of several pushes the push log gives the same time")],
    };
    if let (UnknownArrivalReason::OutsideTheLog, Some(time)) = (arrival.reason, by) {
        line.extend([words("; it was there by "), value(time)]);
    }
    line
}

/// Give the command that investigates a repository again, its name quoted for a shell.
pub fn investigate_again(repository: &RepositoryInvestigation) -> String {
    format!("saw investigate --repo {}", shell_quoted(&full_name(repository)))
}
