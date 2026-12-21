//! The commits that first carry a payload: those whose parents hold none of its versions.

use std::collections::{BTreeMap, BTreeSet};

use saw_git::history::GitRepo;
use saw_git::history::deliveries::{entry_at, parents};
use saw_git::merge::Unread;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::ordered::{Ordered, add_each_once, short};

/// Read the object a commit stores at a path, None when nothing is there.
fn stored_blob(
    repo: &GitRepo<'_>,
    commit: &str,
    path: &SurrogateText,
) -> Result<Option<String>, Unread> {
    let entry = entry_at(repo, commit, path)
        .ok_or_else(|| Unread(format!("every copy of {}", path.with_surrogates_replaced())))?;
    Ok(entry.map(|entry| entry.oid))
}

/// Map each commit that first carries a path's payload to the paths it first carries, given the commits holding a payload version of each path.
pub fn first_carriers(
    repo: &GitRepo<'_>,
    carriers: &BTreeMap<SurrogateText, Vec<String>>,
) -> Result<Ordered<SurrogateText>, Unread> {
    let mut out: Ordered<SurrogateText> = Vec::new();
    for (path, holding) in carriers {
        let holders: BTreeSet<&String> = holding.iter().collect();
        let mut versions = BTreeSet::new();
        for commit in &holders {
            if let Some(blob) = stored_blob(repo, commit, path)? {
                versions.insert(blob);
            }
        }
        for commit in holders {
            let before = parents(repo, commit)
                .ok_or_else(|| Unread(format!("the parents of {}", short(commit))))?;
            let mut held_before = false;
            for parent in &before {
                if stored_blob(repo, parent, path)?.is_some_and(|blob| versions.contains(&blob)) {
                    held_before = true;
                    break;
                }
            }
            if !held_before {
                add_each_once(&mut out, commit, std::slice::from_ref(path));
            }
        }
    }
    Ok(out)
}

/// Add the commits that first carry each path's payload to the deliveries, naming in `unread` each path git could not read.
pub fn add_first_carriers(
    repo: &GitRepo<'_>,
    carriers: &BTreeMap<SurrogateText, Vec<String>>,
    deliveries: &mut Ordered<SurrogateText>,
    unread: &mut Vec<String>,
) {
    for (path, holding) in carriers {
        let one = BTreeMap::from([(path.clone(), holding.clone())]);
        match first_carriers(repo, &one) {
            Ok(found) => {
                for (commit, paths) in found {
                    add_each_once(deliveries, &commit, &paths);
                }
            }
            Err(Unread(subject)) => {
                if !unread.contains(&subject) {
                    unread.push(subject);
                }
            }
        }
    }
}
