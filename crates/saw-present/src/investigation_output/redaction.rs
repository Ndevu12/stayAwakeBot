//! Gives the investigation for sharing outside: every actor, account and owner login and commit author
//! replaced by a pseudonym that stays the same throughout one run, in names, paths and reasons alike.

use saw_model::documents::investigation::{IndicatorKind, Investigation};

/// The actor logins and commit authors of one investigation and the pseudonym of each.
struct Pseudonyms {
    logins: Vec<(String, String)>,
    authors: Vec<(String, String)>,
    /// Every login and author with its pseudonym, the longest first, as text replaces them.
    in_text_names: Vec<(String, String)>,
}

/// Give the investigation with no account indicator, each login as `account_N` and each commit author
/// as `author_N`, numbered in the order the document first names them.
pub fn redacted(investigation: &Investigation) -> Investigation {
    let names = Pseudonyms::of(investigation);
    let mut shared = investigation.clone();
    shared.accounts = shared.accounts.iter().map(|account| names.login(account)).collect();
    for unlisted in &mut shared.unlisted_accounts {
        unlisted.account = names.login(&unlisted.account);
        unlisted.reason = names.in_text(&unlisted.reason);
    }
    for repository in &mut shared.repositories {
        repository.account = names.login(&repository.account);
        repository.name = names.in_text(&repository.name);
        for blob in repository.payload_blobs.iter_mut().chain(repository.review_blobs.iter_mut()) {
            blob.paths = blob.paths.iter().map(|path| names.in_text(path)).collect();
        }
        for why in [&mut repository.not_checked, &mut repository.partly_read].into_iter().flatten() {
            *why = names.in_text(why);
        }
        for commit in &mut repository.carrying_commits {
            commit.author = names.author(&commit.author);
        }
        for state in &mut repository.refs {
            state.reference = names.in_text(&state.reference);
        }
        for arrival in &mut repository.unknown_arrivals {
            arrival.reference = names.in_text(&arrival.reference);
            arrival.place = arrival.place.as_deref().map(|place| names.in_text(place));
        }
        for event in &mut repository.events {
            event.actor = event.actor.as_deref().map(|actor| names.login(actor));
            event.reference = names.in_text(&event.reference);
            event.unknown = event.unknown.as_deref().map(|why| names.in_text(why));
        }
    }
    for burst in &mut shared.bursts {
        burst.actor = names.login(&burst.actor);
        burst.targets = burst.targets.iter().map(|target| names.in_text(target)).collect();
    }
    if let Some(entry) = &mut shared.entry {
        entry.account = names.login(&entry.account);
        entry.repository = names.in_text(&entry.repository);
        entry.actor = entry.actor.as_deref().map(|actor| names.login(actor));
        entry.reference = names.in_text(&entry.reference);
    }
    for risk in &mut shared.at_risk {
        risk.account = names.login(&risk.account);
        risk.repository = names.in_text(&risk.repository);
        risk.reasons = risk.reasons.iter().map(|reason| names.in_text(reason)).collect();
    }
    shared.indicators.retain(|indicator| indicator.kind != IndicatorKind::Actor);
    for indicator in &mut shared.indicators {
        indicator.repositories = indicator.repositories.iter().map(|repository| names.in_text(repository)).collect();
        if matches!(indicator.kind, IndicatorKind::Url | IndicatorKind::FileName) {
            indicator.value = names.in_text(&indicator.value);
        }
    }
    shared
}

impl Pseudonyms {
    fn of(investigation: &Investigation) -> Pseudonyms {
        let mut logins: Vec<String> = Vec::new();
        let events = investigation.repositories.iter().flat_map(|repository| &repository.events).filter_map(|event| event.actor.clone());
        let entry = investigation.entry.iter().filter_map(|entry| entry.actor.clone());
        let bursts = investigation.bursts.iter().map(|burst| burst.actor.clone());
        let indicators = investigation.indicators.iter().filter(|indicator| indicator.kind == IndicatorKind::Actor).map(|indicator| indicator.value.clone());
        let accounts = investigation.accounts.iter().cloned().chain(investigation.unlisted_accounts.iter().map(|unlisted| unlisted.account.clone()));
        let owners = investigation.repositories.iter().map(|repository| repository.account.clone()).chain(investigation.entry.iter().map(|entry| entry.account.clone()));
        let at_risk = investigation.at_risk.iter().map(|risk| risk.account.clone());
        for login in entry.chain(events).chain(bursts).chain(indicators).chain(accounts).chain(owners).chain(at_risk).filter(|login| !login.is_empty()) {
            if !logins.iter().any(|known| known.eq_ignore_ascii_case(&login)) {
                logins.push(login);
            }
        }
        let mut authors: Vec<String> = Vec::new();
        for commit in investigation.repositories.iter().flat_map(|repository| &repository.carrying_commits) {
            if !authors.contains(&commit.author) {
                authors.push(commit.author.clone());
            }
        }
        let logins: Vec<(String, String)> = logins.into_iter().enumerate().map(|(at, login)| (login, format!("account_{}", at + 1))).collect();
        let authors: Vec<(String, String)> = authors.into_iter().enumerate().map(|(at, author)| (author, format!("author_{}", at + 1))).collect();
        let mut in_text_names: Vec<(String, String)> = logins.iter().chain(authors.iter().filter(|(author, _)| !author.is_empty())).cloned().collect();
        in_text_names.sort_by_key(|(name, _)| std::cmp::Reverse(name.len()));
        Pseudonyms { logins, authors, in_text_names }
    }

    fn login(&self, text: &str) -> String {
        self.logins.iter().find(|(login, _)| login.eq_ignore_ascii_case(text)).map_or_else(|| self.in_text(text), |(_, pseudonym)| pseudonym.clone())
    }

    fn author(&self, text: &str) -> String {
        self.authors.iter().find(|(author, _)| author == text).map_or_else(|| text.to_string(), |(_, pseudonym)| pseudonym.clone())
    }

    /// Give text with each login and author it names in whole words replaced, in one pass from the left,
    /// the parts of a ref name that say its kind kept.
    fn in_text(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        while at < text.len() {
            let after_a_word = text[..at].chars().next_back().is_some_and(|ch| ch.is_ascii_alphanumeric());
            let found = (!after_a_word && !says_a_ref_kind(&text[..at]))
                .then(|| self.in_text_names.iter().find(|(name, _)| text.get(at..at + name.len()).is_some_and(|piece| piece.eq_ignore_ascii_case(name)) && !text[at + name.len()..].starts_with(|ch: char| ch.is_ascii_alphanumeric())))
                .flatten();
            match found {
                Some((name, pseudonym)) => {
                    out.push_str(pseudonym);
                    at += name.len();
                }
                None => {
                    let ch = text[at..].chars().next().unwrap_or_default();
                    out.push(ch);
                    at += ch.len_utf8().max(1);
                }
            }
        }
        out
    }
}

/// Tell whether the word after this text says a ref's kind: the part after `refs/`, or the parts of a
/// pull request ref after its number.
fn says_a_ref_kind(before: &str) -> bool {
    if before.ends_with("refs/") {
        return true;
    }
    let Some(number) = before.strip_suffix('/').and_then(|rest| rest.rsplit_once("refs/pull/")).map(|(_, number)| number) else { return false };
    !number.is_empty() && number.chars().all(|ch| ch.is_ascii_digit())
}
