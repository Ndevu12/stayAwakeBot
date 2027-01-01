//! The line `saw investigate` prints for each repository: its state and what to do next.

use saw_model::documents::investigation::{Investigation, RepositoryInvestigation, RepositoryState};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::{PLAIN_LIMIT, plain};

use super::words::{full_name, investigate_again, state_words};

/// Give one plain line per repository, in the order the investigation lists them, then one per
/// account whose repositories could not be listed.
pub fn repository_lines(investigation: &Investigation) -> Vec<String> {
    let shown = |text: &str| plain(&SurrogateText::from(text), PLAIN_LIMIT);
    let unlisted = investigation.unlisted_accounts.iter().map(|unlisted| format!("{}: could not be checked: its repositories could not be listed: {}; run saw investigate on it again.", shown(&unlisted.account), shown(&unlisted.reason)));
    investigation.repositories.iter().map(repository_line).chain(unlisted).collect()
}

fn repository_line(repository: &RepositoryInvestigation) -> String {
    let shown = |text: &str| plain(&SurrogateText::from(text), PLAIN_LIMIT);
    let name = shown(&full_name(repository));
    if let Some(reason) = &repository.not_checked {
        return format!("{name}: could not be checked: {}; run {} again.", shown(reason), shown(&investigate_again(repository)));
    }
    let partly_checked = repository.unread_versions > 0 || !repository.unretrievable.is_empty();
    let history_note = if partly_checked { " Part of its history could not be checked." } else { "" };
    let partly_read = repository.partly_read.as_deref().map(|reason| format!(" Part of it could not be read: {}.", shown(reason))).unwrap_or_default();
    format!("{name}: {}. {}{history_note}{partly_read}", state_words(repository.state), next_step(repository.state))
}

fn next_step(state: RepositoryState) -> &'static str {
    match state {
        RepositoryState::InfectedNow | RepositoryState::TracesAtTip | RepositoryState::CompromisedHistory | RepositoryState::ResidueOnly => "Follow its steps in cleanup.md.",
        RepositoryState::Review => "Run saw scan on a clone of it and read what it found.",
        RepositoryState::NotChecked => "Run saw investigate on it again.",
        RepositoryState::Clean => "Nothing to do.",
    }
}
