//! The proof the rebuilt branches no longer reach the payload: no old commit or carrying path left,
//! no payload object reachable from any branch, and no confirmed version in the rewritten history.

use std::collections::{BTreeMap, BTreeSet};

use saw_git::history_tips::branches::listed_branch_refs;
use saw_git::merge::Unread;
use saw_model::fix_report::amend_outcome::{AmendOutcome, DETAIL_ROOM, names_that_fit};
use saw_model::fix_report::cause::Cause;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::OlderWorkBlocked;
use super::copies::{copies_left, held_elsewhere_only, malware_left};
use super::past::History;
use super::plan_state::{At, OwnedPathCheck, Plan, short};
use super::rebuilt::Rebuilt;
use crate::amend::history::{HistoryPayloads, PathCheck, REWRITTEN_VERSIONS, carries_in, confirmed_versions, judged, payload_left, reached_from, rewrite_boundary};
use crate::amend::plan::where_held;

/// Check what the rebuild delivers still reaches no payload, or refuse.
pub fn verify_rewrite(at: &At<'_, '_, '_>, plan: &Plan<'_>, history: &History<'_>, mut rebuilt: Rebuilt) -> Result<Result<Rebuilt, AmendOutcome>, OlderWorkBlocked> {
    let display = at.run.display;
    let older = history.older_found.clone();
    let blocked = |outcome: AmendOutcome| if older.is_empty() { Ok(Err(outcome)) } else { Err(OlderWorkBlocked(older.clone())) };
    let delivered_tips: BTreeMap<String, String> = rebuilt.deliverable.iter().map(|(_, tip, _)| (tip.clone(), rebuilt.new_tips[tip].clone())).collect();
    let tips: Vec<String> = rebuilt.deliverable.iter().map(|(_, tip, _)| tip.clone()).collect();
    rebuilt.delivered_reach = reached_from(&rebuilt.checked.graph, &tips);
    let mapping = &rebuilt.rebuild.mapping;
    if let Some((sha, _)) = rebuilt.checked.rebuild_plan.iter().find(|(sha, _)| mapping.contains_key(sha) && rebuilt.delivered_reach.contains(sha)) {
        rebuilt.checked.oldest = sha.clone();
    }
    rebuilt.delivered_infected = rebuilt.checked.all_infected.iter().filter(|sha| mapping.contains_key(*sha) && rebuilt.delivered_reach.contains(*sha)).cloned().collect();
    let original_of: BTreeMap<String, String> = mapping.iter().map(|(old, new)| (new.clone(), old.clone())).collect();
    let mut checks: BTreeMap<SurrogateText, OwnedPathCheck<'_>> = BTreeMap::new();
    for path in &rebuilt.payload_paths {
        checks.insert(path.clone(), Box::new(|treeish: &str, at_path: &SurrogateText| judged((at.survives)(treeish, at_path).as_deref())));
    }
    for (path, step) in &plan.clean {
        let (carries, limit, original_of) = (step.carries.clone(), history.clean_in.get(path), &original_of);
        checks.insert(path.clone(), Box::new(move |treeish: &str, at_path: &SurrogateText| {
            let original = original_of.get(treeish).map_or(treeish, String::as_str);
            if plan.keeps_text(at_path, original) {
                return Some(false);
            }
            let narrower = limit.filter(|(region, _)| !region.contains(original)).map(|(_, exact)| exact);
            carries_in(at.objects, treeish, at_path, &**narrower.unwrap_or(&carries))
        }));
    }
    let path_checks: BTreeMap<SurrogateText, PathCheck<'_>> = checks.iter().map(|(path, check)| (path.clone(), &**check as PathCheck<'_>)).collect();
    let rewritten: Vec<(String, String)> = rebuilt.deliverable.iter().map(|(name, tip, _)| (name.clone(), delivered_tips[tip].clone())).collect();
    let rebuilt_commits: BTreeSet<String> = mapping.values().cloned().collect();
    let (left, unread_rewrite) = payload_left(at.objects, &rebuilt.checked.all_infected, &rebuilt_commits, &rewritten, &path_checks, &plan.removals.blobs);
    if !left.is_empty() {
        return blocked(plan.refuse(display, Cause::PayloadStillReachable, &left.iter().take(3).cloned().collect::<Vec<_>>().join("; ")));
    }
    let unconfirmed = &mut rebuilt.checked.unconfirmed;
    unconfirmed.extend(unread_rewrite);
    let covered: BTreeSet<String> = rebuilt.checked.heads.iter().map(|(name, _, _)| name.clone()).collect();
    let mut post_view = rewritten.clone();
    match listed_branch_refs(at.view) {
        None => unconfirmed.push("the other branches".into()),
        Some(others) => post_view.extend(others.into_iter().filter(|(name, _, _)| !covered.contains(name)).map(|(name, _, tip)| (name, tip))),
    }
    let post_tips: Vec<String> = post_view.iter().map(|(_, tip)| tip.clone()).collect();
    let reached = at.objects.objects_reached(&post_tips, &[]);
    let held: BTreeSet<&String> = reached.iter().flat_map(|reached| rebuilt.checked.malicious_oids.iter().filter(|oid| reached.contains(*oid))).collect();
    let elsewhere = held_elsewhere_only(at, plan, history, held, &post_view).unwrap_or_default();
    let malicious = &rebuilt.checked.malicious_oids.difference(&elsewhere).cloned().collect::<BTreeSet<String>>();
    match &reached {
        None => unconfirmed.push("every branch".into()),
        Some(reached) if reached.iter().any(|oid| malicious.contains(oid)) => {
            let (mut holding, mut unread) = (Vec::new(), Vec::new());
            for (name, tip) in &post_view {
                match at.objects.objects_reached(std::slice::from_ref(tip), &[]) {
                    None => unread.push(name.clone()),
                    Some(one) if one.iter().any(|oid| malicious.contains(oid)) => holding.push(name.clone()),
                    Some(_) => {}
                }
            }
            let held: Vec<String> = reached.intersection(malicious).take(3).cloned().collect();
            let place = names_that_fit(&where_held(at.objects, &post_tips, &held, &original_of), DETAIL_ROOM);
            let mut named = if holding.is_empty() { unread } else { holding.clone() };
            named.sort();
            let branches = names_that_fit(&named, DETAIL_ROOM);
            let detail = if !place.is_empty() && !holding.is_empty() { format!("{place} on {branches}") } else if !place.is_empty() { place } else { branches };
            return blocked(plan.refuse(display, Cause::PayloadStillReachable, &detail));
        }
        Some(_) => {}
    }
    match malware_left(at, plan, &post_view) {
        Ok(left) if left.is_empty() => {}
        Ok(left) => return blocked(plan.refuse(display, Cause::PayloadStillReachable, &names_that_fit(&left, DETAIL_ROOM))),
        Err(Unread(what)) => unconfirmed.push(what),
    }
    let set_aside = rebuilt.checked.heads.iter().filter(|(name, _, _)| rebuilt.isolated.iter().any(|branch| branch.name == *name)).map(|(name, tip, _)| (name.clone(), tip.clone()));
    let every_branch: Vec<(String, String)> = post_view.iter().cloned().chain(set_aside).collect();
    match copies_left(at, plan, history, &elsewhere, &every_branch) {
        Ok(left) => rebuilt.copies_left = left,
        Err(Unread(what)) => unconfirmed.push(what),
    }
    let judged_clean = history.payloads.judged.difference(&history.payloads.confirmed).cloned().collect();
    let mut again = HistoryPayloads { judged: judged_clean, ..HistoryPayloads::default() };
    let new_tips: Vec<String> = rewritten.iter().map(|(_, tip)| tip.clone()).collect();
    let payloads = &history.payloads;
    let linked = at.linked.clone().and(&payloads.linked);
    let skip = |path: &SurrogateText, oid: &str| {
        let version = (path.clone(), oid.to_string());
        let is_left_to_the_operator = || linked.files_behind(path).any(|file| plan.unhandled.contains(&file.with_surrogates_replaced()));
        !payloads.repaired.contains(&version) && !plan.kept.contains_key(path) && (is_left_to_the_operator() || history.left_to_another_step(at, plan, path, oid) || payloads.named.contains(&version))
    };
    let still: BTreeSet<String> = confirmed_versions(at.reading, &new_tips, &rewrite_boundary(&rebuilt.checked.rebuild_plan), &skip, &mut again, REWRITTEN_VERSIONS, None).into_iter().map(|(_, entry)| format!("{} in {}", entry.path.with_surrogates_replaced(), short(&entry.commit))).collect();
    if !still.is_empty() {
        return blocked(plan.refuse(display, Cause::PayloadStillReachable, &names_that_fit(&still.into_iter().collect::<Vec<_>>(), DETAIL_ROOM)));
    }
    unconfirmed.extend(again.unread.iter().cloned());
    rebuilt.rewritten_partly = (again.partly_read.clone(), again.runnable.clone());
    let arrived = &rebuilt.checked.arrived_oids;
    if reached.as_ref().is_some_and(|reached| reached.iter().any(|oid| arrived.contains(oid))) {
        for (name, tip) in &post_view {
            match at.objects.objects_reached(std::slice::from_ref(tip), &[]) {
                None => rebuilt.checked.unconfirmed.push(format!("branch {name}")),
                Some(one) if one.iter().any(|oid| arrived.contains(oid)) => rebuilt.arrived_on.push(name.clone()),
                Some(_) => {}
            }
        }
    }
    Ok(Ok(rebuilt))
}
