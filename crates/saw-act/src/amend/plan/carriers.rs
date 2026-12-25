//! Which commits and versions carry a confirmed payload: the commits after a delivery, the first
//! carriers of each version, where a version is held and the paths it was also held at.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use saw_git::history::GitRepo;
use saw_git::history::deliveries::is_ancestor;
use saw_git::history::reads::ObjectReads;
use saw_git::merge::Unread;
use saw_git::pushed::CommitWithParents;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::{PlanRepo, Survives, foreign_history, short};
use crate::amend::history::{Version, naming_unread, stored_entry};
use crate::remediation::delivery::{Ordered, add_first_carriers, first_carriers};
use crate::remediation::oracle::could_not_judge;

/// Find the commits of a rebuild plan, parents first, that are a delivery commit or come after one, None when git could not tell.
pub fn commits_after(objects: &GitRepo<'_>, plan: &[CommitWithParents], forms: &[String]) -> Option<BTreeSet<String>> {
    let inside: BTreeSet<&String> = plan.iter().map(|(sha, _)| sha).collect();
    let mut out = BTreeSet::new();
    for (sha, parents) in plan {
        if forms.contains(sha) || parents.iter().any(|parent| out.contains(parent)) {
            out.insert(sha.clone());
            continue;
        }
        for parent in parents.iter().filter(|parent| !inside.contains(parent)) {
            let answers: Vec<Option<bool>> = forms.iter().map(|form| is_ancestor(objects, form, parent)).collect();
            if answers.contains(&Some(true)) {
                out.insert(sha.clone());
                break;
            }
            if answers.contains(&None) {
                return None;
            }
        }
    }
    Some(out)
}

/// Find the other paths a file's first carried versions were also held at, each with the version it
/// shares, None when the history is too long to walk.
pub fn former_paths(objects: &GitRepo<'_>, path: &SurrogateText, holders: &[String]) -> Result<Option<Vec<(SurrogateText, String)>>, Unread> {
    let mut found: Vec<(SurrogateText, String)> = Vec::new();
    for (sha, _paths) in first_carriers(objects, &BTreeMap::from([(path.clone(), holders.to_vec())]))? {
        let Some(entry) = stored_entry(objects, &sha, path)? else { continue };
        let Some(paths) = objects.blob_paths(&entry.oid)? else { return Ok(None) };
        for other in paths {
            if other != *path && !found.iter().any(|(known, _)| *known == other) {
                found.push((other, entry.oid.clone()));
            }
        }
    }
    Ok(Some(found))
}

/// Name a file and a commit holding each version, as `path in commit`, naming the commit each rebuilt one replaces.
pub fn where_held(objects: &GitRepo<'_>, tips: &[String], oids: &[String], original_of: &BTreeMap<String, String>) -> Vec<String> {
    let mut out = Vec::new();
    for oid in oids {
        if let Some((commit, path)) = objects.blob_holder(oid, tips) {
            let original = original_of.get(&commit).unwrap_or(&commit);
            out.push(format!("{} in {}", path.with_surrogates_replaced(), short(original)));
        }
    }
    out
}

/// Tells whether a file's text carries the payload.
pub type TextCheck<'c> = Rc<dyn Fn(&str) -> bool + 'c>;

/// Narrow a footprint check to the versions of a file saw confirmed, None when git could not read one of them.
pub fn only_the_confirmed<'c>(objects: &GitRepo<'_>, path: &SurrogateText, carries: TextCheck<'c>, confirmed: &BTreeSet<Version>) -> Option<TextCheck<'c>> {
    let mut texts = BTreeSet::new();
    for (found, blob) in confirmed {
        if found == path {
            texts.insert(objects.blob_text(blob)?);
        }
    }
    Some(Rc::new(move |text: &str| texts.contains(text) && carries(text)))
}

/// Keep the commits whose version of a file saw confirmed.
pub fn holding_a_confirmed_version(objects: &GitRepo<'_>, path: &SurrogateText, commits: &[String], confirmed: &BTreeSet<Version>) -> Result<Vec<String>, Unread> {
    let versions: BTreeSet<&String> = confirmed.iter().filter(|(found, _)| found == path).map(|(_, blob)| blob).collect();
    let mut out = Vec::new();
    for sha in commits {
        if stored_entry(objects, sha, path)?.is_some_and(|entry| versions.contains(&entry.oid)) {
            out.push(sha.clone());
        }
    }
    Ok(out)
}

/// Name the versions the infected commits delivered that carry a confirmed payload, naming in `unread` a version git could not read or judge.
pub fn confirmed_deliveries(objects: &GitRepo<'_>, infected: &Ordered<SurrogateText>, survives: Survives<'_>, unread: &mut Vec<String>) -> BTreeMap<SurrogateText, BTreeSet<String>> {
    let mut out: BTreeMap<SurrogateText, BTreeSet<String>> = BTreeMap::new();
    for (sha, paths) in infected {
        for path in paths {
            let proven = naming_unread(unread, || {
                let Some(entry) = stored_entry(objects, sha, path)? else { return Ok(None) };
                let verdict = survives(sha, path);
                if could_not_judge(verdict.as_deref()) {
                    return Err(Unread(format!("every copy of {}", path.with_surrogates_replaced())));
                }
                Ok(verdict.is_some().then_some(entry.oid))
            });
            if let Some(Some(oid)) = proven {
                out.entry(path.clone()).or_default().insert(oid);
            }
        }
    }
    out
}

/// Add the commits that first bring in each confirmed version to the deliveries, naming in `unread` a
/// path whose history is too long to walk or that git could not read.
pub fn add_version_carriers(repo: &PlanRepo<'_>, proven: &BTreeMap<SurrogateText, BTreeSet<String>>, deliveries: &mut Ordered<SurrogateText>, unread: &mut Vec<String>) {
    for (path, oids) in proven {
        for oid in oids {
            let walked = naming_unread(unread, || {
                foreign_history(repo, path, oid)?.ok_or_else(|| Unread(format!("every copy of {}", path.with_surrogates_replaced())))
            });
            if let Some((_holders, foreign)) = walked {
                add_first_carriers(repo.objects, &BTreeMap::from([(path.clone(), foreign)]), deliveries, unread);
            }
        }
    }
}

/// Tell whether a commit holds a path, None when git could not tell.
pub fn path_at(objects: &GitRepo<'_>, treeish: &str, path: &SurrogateText) -> Option<bool> {
    objects.entry_at(treeish, path).map(|entry| entry.is_some())
}
