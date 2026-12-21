//! The files a payload's own commit added, and where the ones taken out are still stored.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use saw_git::Git;
use saw_git::history::GitRepo;
use saw_git::history::deliveries::commit_named;
use saw_git::history::reads::ObjectReads;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::held::{StoredJudge, versions_held};
use super::verdict::{Arrivals, HistoryHold, HoldPlace, TakenOut};
use crate::remediation::delivery::{Unread, came_after, commits_carrying};

/// What the questions about arrivals came to before the taken-out versions are placed in the history.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArrivalAnswers {
    pub undecided_files: Vec<SurrogateText>,
    pub first_commits: Vec<String>,
    pub unread: Vec<String>,
    pub unread_records: Vec<String>,
    pub taken: Vec<TakenOut>,
    pub not_saved: bool,
    pub holds_its_history: bool,
}

/// Collect the commits whose version of a path the judge confirms, or what git could not read.
pub fn confirmed_versions(repo: &GitRepo<'_>, path: &SurrogateText, stored: &dyn StoredJudge) -> Result<Vec<String>, Unread> {
    let missed: RefCell<Option<Unread>> = RefCell::new(None);
    let confirmed = |sha: &str, at: &SurrogateText| -> bool {
        if missed.borrow().is_some() {
            return false;
        }
        let verdict = match repo.entry_at(sha, at) {
            None => None,
            Some(None) => Some(false),
            Some(Some(entry)) => stored.confirms(at, &(entry.mode, entry.oid)),
        };
        verdict.unwrap_or_else(|| {
            *missed.borrow_mut() = Some(Unread(format!("every copy of {}", at.with_surrogates_replaced())));
            false
        })
    };
    let found = commits_carrying(repo, path, &confirmed)?;
    if let Some(unread) = missed.into_inner() {
        return Err(unread);
    }
    found.ok_or_else(|| Unread(format!("every copy of {}", path.with_surrogates_replaced())))
}

/// Keep, in each place that still stores a taken-out file, the files whose version came from its delivery or after it.
pub fn delivered_holds(repo: &GitRepo<'_>, holds: Vec<HistoryHold>, forms_at: &BTreeMap<SurrogateText, BTreeSet<String>>) -> Vec<HistoryHold> {
    let mut out = Vec::new();
    for hold in holds {
        if hold.place == HoldPlace::Stash {
            out.push(hold);
            continue;
        }
        let place = if hold.place == HoldPlace::Head { "HEAD".to_string() } else { format!("refs/heads/{}", hold.name) };
        let commit = commit_named(repo, &place);
        let paths: Vec<SurrogateText> = hold
            .paths
            .iter()
            .filter(|path| {
                let forms: Vec<String> = forms_at.get(*path).into_iter().flatten().cloned().collect();
                commit.is_empty() || came_after(repo, path, &forms, &commit) != Some(false)
            })
            .cloned()
            .collect();
        if !paths.is_empty() {
            out.push(HistoryHold { paths, ..hold });
        }
    }
    out
}

/// Place the versions the operator chose to take out in the history and settle the arrivals.
pub fn settled_arrivals(git: &Git, repo: &Path, answers: ArrivalAnswers, baseref: &str, fix_branch: &str) -> Arrivals {
    let mut versions: BTreeMap<SurrogateText, BTreeSet<String>> = BTreeMap::new();
    let mut forms_at: BTreeMap<SurrogateText, BTreeSet<String>> = BTreeMap::new();
    for (path, blob, forms) in &answers.taken {
        versions.entry(path.clone()).or_default().insert(blob.clone());
        forms_at.entry(path.clone()).or_default().extend(forms.iter().cloned());
    }
    let stored = versions_held(git, repo, &versions, baseref, fix_branch);
    let taken_out_held = delivered_holds(&GitRepo::new(repo, git, None), stored.holds, &forms_at);
    let whole = answers.first_commits.is_empty() || answers.holds_its_history;
    let mut unread = answers.unread;
    if !whole {
        unread.extend(answers.first_commits.iter().cloned());
    }
    if !stored.unread.is_empty() {
        unread.push(stored.unread);
    }
    let take_out: BTreeSet<TakenOut> = answers.taken.into_iter().collect();
    Arrivals {
        files: answers.undecided_files,
        first_commits: if whole { answers.first_commits } else { Vec::new() },
        unread,
        unread_records: answers.unread_records,
        take_out: take_out.into_iter().collect(),
        taken_out_held,
        not_saved: answers.not_saved,
    }
}
