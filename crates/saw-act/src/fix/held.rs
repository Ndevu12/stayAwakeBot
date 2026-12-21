//! What the history still stores at the paths a run cleared from the checkout.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use saw_git::calls::{LS_TREE_ALL, REV_LIST_STASH, REV_PARSE_QUIETLY, SYMBOLIC_REF_BRANCH};
use saw_git::history::GitRepo;
use saw_git::history::deliveries::{commit_named, is_ancestor};
use saw_git::history_tips::refs_in;
use saw_git::own_view::OwnView;
use saw_git::working_tree::listed_entries::{Entries, Entry, entries_of, path_key};
use saw_git::{Call, Git, Request};
use saw_platform::programs::Finished;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::program_text::{decoded_text, split_lines};

use super::verdict::{History, HistoryHold, HoldPlace, Remedy};
use crate::remediation::live::StoredContent;

const LOCAL_REF: &str = "refs/heads/";
const ORIGIN_REF: &str = "refs/remotes/origin/";

/// Judges whether a stored entry at a path is confirmed, None when it could not be read.
pub trait StoredJudge {
    fn confirms(&self, path: &SurrogateText, entry: &Entry) -> Option<bool>;
}

impl StoredJudge for StoredContent<'_> {
    fn confirms(&self, path: &SurrogateText, entry: &Entry) -> Option<bool> {
        StoredContent::confirms(self, path, entry)
    }
}

/// Confirms only the versions named for each path.
pub struct ExactVersions<'a>(pub &'a BTreeMap<SurrogateText, BTreeSet<String>>);

impl StoredJudge for ExactVersions<'_> {
    fn confirms(&self, path: &SurrogateText, entry: &Entry) -> Option<bool> {
        Some(self.0.get(path).is_some_and(|ids| ids.contains(&entry.1)))
    }
}

/// What git could not answer that the verdict depends on.
struct Unanswered(String);

/// The repository and the git that reads it.
struct Place<'a> {
    git: &'a Git,
    repo: &'a Path,
}

impl Place<'_> {
    fn run(&self, call: Call) -> Result<Finished, Unanswered> {
        self.git.run(&Request::new(Some(self.repo), call)).map_err(|_| Unanswered("git could not run".to_string()))
    }

    fn history(&self) -> GitRepo<'_> {
        GitRepo::new(self.repo, self.git, None)
    }
}

/// Find the places that still store confirmed content at the paths, each with its remedy.
pub fn history_holds(git: &Git, repo: &Path, paths: &[SurrogateText], baseref: &str, stored: &StoredContent<'_>, fix_branch: &str) -> History {
    let paths: Vec<SurrogateText> = paths.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect();
    if paths.is_empty() {
        return History::default();
    }
    holds(&Place { git, repo }, &paths, baseref, stored, fix_branch)
}

/// Find the places that still store one of the named versions of each path.
pub fn versions_held(git: &Git, repo: &Path, versions: &BTreeMap<SurrogateText, BTreeSet<String>>, baseref: &str, fix_branch: &str) -> History {
    let paths: Vec<SurrogateText> = versions.iter().filter(|(_, ids)| !ids.is_empty()).map(|(path, _)| path.clone()).collect();
    if paths.is_empty() {
        return History::default();
    }
    holds(&Place { git, repo }, &paths, baseref, &ExactVersions(versions), fix_branch)
}

fn holds(place: &Place<'_>, paths: &[SurrogateText], baseref: &str, judge: &dyn StoredJudge, fix_branch: &str) -> History {
    let found = at_head(place, paths, baseref, judge).and_then(|mut found| {
        found.extend(on_branches(place, paths, baseref, judge, fix_branch)?);
        found.extend(in_stash(place, paths, judge)?);
        Ok(found)
    });
    match found {
        Ok(holds) => History { holds, ..History::default() },
        Err(Unanswered(why)) => History { unread: why, ..History::default() },
    }
}

/// Name the paths whose entries in a stored version the judge confirms.
fn held_at(place: &Place<'_>, treeish: &str, paths: &[SurrogateText], judge: &dyn StoredJudge) -> Result<Vec<SurrogateText>, Unanswered> {
    let key = path_key(place.git, place.repo);
    let listed = place.run(LS_TREE_ALL.with(&[treeish])).ok().filter(Finished::succeeded);
    let Some(listed) = listed else {
        return Err(Unanswered("git could not list the files of a stored version".to_string()));
    };
    let mut found = Entries::new();
    for (path, entries) in entries_of(&listed.stdout, false) {
        found.entry(key(&path)).or_default().extend(entries);
    }
    let mut held = Vec::new();
    for path in paths {
        let verdicts: Vec<Option<bool>> = found.get(&key(path)).into_iter().flatten().map(|entry| judge.confirms(path, entry)).collect();
        if verdicts.contains(&None) {
            return Err(Unanswered(format!("git could not read {} in a stored version", path.with_surrogates_replaced())));
        }
        if verdicts.contains(&Some(true)) {
            held.push(path.clone());
        }
    }
    Ok(held)
}

/// Tell whether a revision names a commit, giving its id.
fn commit_of(place: &Place<'_>, revision: &str) -> Result<Option<String>, Unanswered> {
    let done = place.run(REV_PARSE_QUIETLY.with(&[&format!("{revision}^{{commit}}")]))?;
    Ok(done.succeeded().then(|| decoded_text(&done.stdout).trim().to_string()))
}

/// Choose the pull request when the base reaches a commit, an amend when it does not, naming the commit as given when git cannot tell.
fn remedy(place: &Place<'_>, commit: &str, named: &str, baseref: &str) -> Result<Remedy, Unanswered> {
    let unanswered = || Unanswered(format!("could not tell whether {baseref} reaches {named}"));
    let base = commit_named(&place.history(), baseref);
    if base.is_empty() {
        return Err(unanswered());
    }
    match is_ancestor(&place.history(), commit, &base) {
        Some(true) => Ok(Remedy::FixPr),
        Some(false) => Ok(Remedy::Amend),
        None => Err(unanswered()),
    }
}

fn on_a_remote(place: &Place<'_>, commit: &str) -> bool {
    refs_in(&OwnView::new(place.git, None, place.repo), &["refs/remotes/"], None, Some(commit)).is_some_and(|refs| !refs.is_empty())
}

fn current_branch(place: &Place<'_>) -> Result<String, Unanswered> {
    let done = place.run(SYMBOLIC_REF_BRANCH.call())?;
    Ok(if done.succeeded() { decoded_text(&done.stdout).trim().to_string() } else { String::new() })
}

fn at_head(place: &Place<'_>, paths: &[SurrogateText], baseref: &str, judge: &dyn StoredJudge) -> Result<Vec<HistoryHold>, Unanswered> {
    let Some(commit) = commit_of(place, "HEAD")? else { return Ok(Vec::new()) };
    let held = held_at(place, &commit, paths, judge)?;
    if held.is_empty() {
        return Ok(Vec::new());
    }
    let remedy = remedy(place, &commit, &commit, baseref)?;
    let branch = current_branch(place)?;
    let name = if branch.is_empty() { "HEAD".to_string() } else { branch };
    let on_remote = remedy == Remedy::Amend && on_a_remote(place, &commit);
    Ok(vec![HistoryHold { place: HoldPlace::Head, name, paths: held, remedy, on_remote }])
}

/// Name the branch a ref stands for, empty for a ref that is no such branch.
fn branch_name_of(name: &str) -> &str {
    if let Some(short) = name.strip_prefix(LOCAL_REF) {
        return short;
    }
    let short = name.strip_prefix(ORIGIN_REF).unwrap_or_default();
    if matches!(short, "HEAD" | "notes") || short.starts_with("notes/") || short.starts_with("replace/") { "" } else { short }
}

/// List each local head and fetched origin branch as (branch, ref, commit), sorted.
fn listed_branch_refs(place: &Place<'_>) -> Option<Vec<(String, String, String)>> {
    let tips = refs_in(&OwnView::new(place.git, None, place.repo), &[LOCAL_REF, ORIGIN_REF], None, None)?;
    let mut listed: Vec<(String, String, String)> =
        tips.into_iter().map(|(name, tip)| (branch_name_of(&name).to_string(), name, tip)).filter(|(branch, _, _)| !branch.is_empty()).collect();
    listed.sort();
    Some(listed)
}

fn on_branches(place: &Place<'_>, paths: &[SurrogateText], baseref: &str, judge: &dyn StoredJudge, fix_branch: &str) -> Result<Vec<HistoryHold>, Unanswered> {
    let listed = listed_branch_refs(place).ok_or_else(|| Unanswered("could not list the branches".to_string()))?;
    let skipped = [current_branch(place)?, fix_branch.to_string()];
    let mut holds: Vec<(String, HistoryHold)> = Vec::new();
    for (name, full, tip) in listed {
        if skipped.contains(&name) {
            continue;
        }
        let held = held_at(place, &tip, paths, judge)?;
        if held.is_empty() {
            continue;
        }
        let remedy = remedy(place, &tip, &full, baseref)?;
        match holds.iter_mut().find(|(seen, _)| *seen == name) {
            None => {
                let shown = full.strip_prefix(LOCAL_REF).unwrap_or(&full);
                let shown = shown.strip_prefix("refs/remotes/").unwrap_or(shown).to_string();
                holds.push((name, HistoryHold { place: HoldPlace::Branch, name: shown, paths: held, remedy, on_remote: false }));
            }
            Some((_, earlier)) => {
                let merged: BTreeSet<SurrogateText> = earlier.paths.iter().cloned().chain(held).collect();
                earlier.paths = merged.into_iter().collect();
                earlier.remedy = if earlier.remedy == Remedy::Amend || remedy == Remedy::Amend { Remedy::Amend } else { remedy };
            }
        }
    }
    Ok(holds.into_iter().map(|(_, hold)| hold).collect())
}

fn in_stash(place: &Place<'_>, paths: &[SurrogateText], judge: &dyn StoredJudge) -> Result<Vec<HistoryHold>, Unanswered> {
    if !place.run(REV_PARSE_QUIETLY.with(&["refs/stash"]))?.succeeded() {
        return Ok(Vec::new());
    }
    let listing = place.run(REV_LIST_STASH.call())?;
    if !listing.succeeded() {
        return Err(Unanswered("could not list the stash".to_string()));
    }
    let mut holds = Vec::new();
    for (index, commit) in split_lines(&decoded_text(&listing.stdout)).into_iter().map(str::trim).filter(|line| !line.is_empty()).enumerate() {
        let mut held: BTreeSet<SurrogateText> = BTreeSet::new();
        for part in [commit.to_string(), format!("{commit}^2"), format!("{commit}^3")] {
            if part != commit && commit_of(place, &part)?.is_none() {
                continue;
            }
            held.extend(held_at(place, &part, paths, judge)?);
        }
        if !held.is_empty() {
            holds.push(HistoryHold { place: HoldPlace::Stash, name: format!("stash@{{{index}}}"), paths: held.into_iter().collect(), remedy: Remedy::NamedOnly, on_remote: false });
        }
    }
    Ok(holds)
}
