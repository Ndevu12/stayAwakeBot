//! What a commit added and changed against its parents, and the delivery that added a file.

use std::collections::{BTreeMap, BTreeSet};

use saw_git::history::GitRepo;
use saw_git::history::deliveries::{GITLINK_MODE, changed_without_renames, entries_at, parents};
use saw_git::merge::Unread;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::ordered::{Ordered, short};

/// What one commit brought: each file it added with its blob, every other path it gave new content, and whether it has no parent.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Brought {
    pub commit: String,
    pub added: Vec<(SurrogateText, String)>,
    pub changed: Vec<SurrogateText>,
    pub parentless: bool,
}

impl Brought {
    /// Tell whether the commit added a file.
    pub fn added_path(&self, path: &SurrogateText) -> bool {
        self.added.iter().any(|(added, _)| added == path)
    }
}

/// The delivery that added a file, the payload paths taken out of it, and whether git could not read what a delivery added.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Origin {
    pub commit: String,
    pub payloads: Vec<SurrogateText>,
    pub unread: bool,
}

/// Find which of the paths none of a commit's parents stores.
pub fn born_at_merge(
    repo: &GitRepo<'_>,
    commit: &str,
    paths: &BTreeSet<SurrogateText>,
) -> Result<BTreeSet<SurrogateText>, Unread> {
    let before =
        parents(repo, commit).ok_or_else(|| Unread(format!("the parents of {}", short(commit))))?;
    let mut born = paths.clone();
    for parent in before {
        if born.is_empty() {
            break;
        }
        let asked: Vec<SurrogateText> = born.iter().cloned().collect();
        let stored = entries_at(repo, &parent, Some(&asked))
            .ok_or_else(|| Unread(format!("the files of {}", short(&parent))))?;
        for (path, entry) in stored {
            if entry.mode != GITLINK_MODE {
                born.remove(&path);
            }
        }
    }
    Ok(born)
}

/// Read what a commit added and changed against its parents.
pub fn brought_by(repo: &GitRepo<'_>, commit: &str) -> Result<Brought, Unread> {
    let before =
        parents(repo, commit).ok_or_else(|| Unread(format!("what {} added", short(commit))))?;
    let files_of = || Unread(format!("the files of {}", short(commit)));
    if before.is_empty() {
        let held = entries_at(repo, commit, None).ok_or_else(files_of)?;
        let mut added: Vec<(SurrogateText, String)> = held
            .into_iter()
            .filter(|(_, entry)| entry.is_blob())
            .map(|(path, entry)| (path, entry.oid))
            .collect();
        added.sort();
        return Ok(Brought {
            commit: commit.to_string(),
            added,
            changed: Vec::new(),
            parentless: true,
        });
    }
    let mut differing = BTreeSet::new();
    for (at, parent) in before.iter().enumerate() {
        let changed = changed_without_renames(repo, parent, commit, "AMT")
            .ok_or_else(|| Unread(format!("what {} changes", short(commit))))?;
        differing = if at == 0 {
            changed
        } else {
            differing.intersection(&changed).cloned().collect()
        };
    }
    let born = born_at_merge(repo, commit, &differing)?;
    let asked: Vec<SurrogateText> = differing.iter().cloned().collect();
    let held: BTreeMap<SurrogateText, _> = entries_at(repo, commit, Some(&asked))
        .ok_or_else(files_of)?
        .into_iter()
        .collect();
    let added: Vec<(SurrogateText, String)> = born
        .iter()
        .filter_map(|path| {
            held.get(path)
                .filter(|entry| entry.is_blob())
                .map(|entry| (path.clone(), entry.oid.clone()))
        })
        .collect();
    let changed = differing
        .into_iter()
        .filter(|path| !added.iter().any(|(added, _)| added == path))
        .collect();
    Ok(Brought {
        commit: commit.to_string(),
        added,
        changed,
        parentless: false,
    })
}

/// Read what each commit brought, once each, None where git could not read it.
pub fn brought_by_each(
    repo: &GitRepo<'_>,
    commits: &[String],
    known: &mut BTreeMap<String, Option<Brought>>,
) {
    for commit in commits {
        if !known.contains_key(commit) {
            known.insert(commit.clone(), brought_by(repo, commit).ok());
        }
    }
}

/// Find the delivery that added a file, given each delivery's payload paths and what each brought.
pub fn origin_of(
    path: &SurrogateText,
    deliveries: &Ordered<SurrogateText>,
    brought: &BTreeMap<String, Option<Brought>>,
) -> Origin {
    let mut unread = false;
    for (commit, payloads) in deliveries {
        match brought.get(commit).cloned().flatten() {
            None => unread = true,
            Some(found) if found.added_path(path) => {
                return Origin {
                    commit: commit.clone(),
                    payloads: payloads.clone(),
                    unread: false,
                };
            }
            Some(_) => {}
        }
    }
    Origin {
        unread,
        ..Origin::default()
    }
}
