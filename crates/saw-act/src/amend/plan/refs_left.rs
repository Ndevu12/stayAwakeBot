//! What a rewrite would leave behind: a checkout in the way, branches it does not cover that still
//! carry the payload, and refs that still reach it.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use saw_git::LOCAL_TIMEOUT;
use saw_git::history_tips::branches::listed_branch_refs;
use saw_git::history_tips::history_tips;
use saw_git::write::amend::{checkout_holding, is_dirty};
use saw_model::fix_report::amend_outcome::Reason;
use saw_model::fix_report::cause::Cause;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::PlanRepo;
use crate::amend::history::PathCheck;

/// Tell whether a checkout holding a branch has changes: the branch with its reason when one does.
pub fn checkout_in_the_way(repo: &PlanRepo<'_>, scratch: &Scratch, name: &str) -> BTreeMap<String, Reason> {
    let in_the_way = BTreeMap::from([(name.to_string(), Reason::with(Cause::WorkingTreeNotClean, name, ""))]);
    match checkout_holding(repo.git, repo.repo, name) {
        Err(_) => in_the_way,
        Ok(Some(holder)) if is_dirty(repo.git, scratch, &holder) => in_the_way,
        Ok(_) => BTreeMap::new(),
    }
}

/// Find the branches not yet covered that still carry the payload by any corrected path's check, and what could not be confirmed either way.
pub fn branches_left(repo: &PlanRepo<'_>, checks: &[(SurrogateText, PathCheck<'_>)], covered: &BTreeSet<String>) -> (Vec<String>, Vec<String>) {
    if checks.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let Some(listed) = listed_branch_refs(repo.view) else { return (Vec::new(), vec!["the other branches".to_string()]) };
    let (mut out, mut unsure) = (BTreeSet::new(), BTreeSet::new());
    for (name, reference, _tip) in listed {
        if covered.contains(&name) {
            continue;
        }
        for (path, check) in checks {
            match check(&reference, path) {
                None => {
                    unsure.insert(format!("branch {name}"));
                }
                Some(true) => {
                    out.insert(name.clone());
                    break;
                }
                Some(false) => {}
            }
        }
    }
    (out.into_iter().collect(), unsure.into_iter().collect())
}

/// Name the refs whose history still reaches any of the payload's blob and commit ids, excluding what the clean tips reach, and what could not be established.
pub fn refs_still_reaching(repo: &PlanRepo<'_>, oids: &BTreeSet<String>, clean_tips: &[String]) -> (Vec<String>, Vec<String>) {
    if oids.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let (candidates, mut unsure) = history_tips(repo.view);
    if candidates.is_empty() {
        return (Vec::new(), unsure);
    }
    let tips: Vec<String> = candidates.iter().map(|(_, sha)| sha.clone()).collect();
    let everything = repo.objects.objects_reached(&tips, clean_tips);
    if everything.as_ref().is_some_and(|reached| reached.is_disjoint(oids)) {
        return (Vec::new(), unsure);
    }
    let deadline = everything.is_none().then(|| Instant::now() + LOCAL_TIMEOUT);
    let mut holding = BTreeSet::new();
    for (at, (name, sha)) in candidates.iter().enumerate() {
        if deadline.is_some_and(|deadline| Instant::now() > deadline) {
            unsure.push(format!("{} more refs", candidates.len() - at));
            break;
        }
        match repo.objects.objects_reached(std::slice::from_ref(sha), clean_tips) {
            None => unsure.push(name.clone()),
            Some(reached) if !reached.is_disjoint(oids) => {
                holding.insert(name.clone());
            }
            Some(_) => {}
        }
    }
    (holding.into_iter().collect(), unsure)
}
