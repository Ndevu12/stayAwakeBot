//! The checks before any commit is rebuilt: the branches that reach the payload and none left off
//! the plan, the commits to rebuild, how they are signed and by whom, and each branch's remote head.

use std::collections::{BTreeMap, BTreeSet};

use saw_git::history::deliveries::{commit_named, is_ancestor};
use saw_git::pushed::CommitWithParents;
use saw_git::working_tree::saved_branch::committer_identity;
use saw_git::write::commit_signing::any_signed;
use saw_git::write::rebuild::{commits_to_rebuild, ordered_graph};
use saw_git::write::signing_decision::{SigningStatus, signing_status};
use saw_model::fix_report::amend_outcome::{AmendOutcome, DETAIL_ROOM, Reason, names_that_fit};
use saw_model::fix_report::cause::Cause;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::arrivals::SettledArrivals;
use super::committer::{publishing_identity, signer_pinned};
use super::past::History;
use super::plan_state::{At, OwnedPathCheck, Plan, short};
use crate::amend::history::{PathCheck, Version, arrived_versions, branches_carrying_any, carries_in, holds, judged, merge_payload, payload_blobs};
use crate::amend::plan::{branches_left, commits_after};

/// What the checks settled for the rebuild: the heads, the graph and plan, the payload objects, where each removal applies, the signing and the remote heads.
pub struct Checked {
    pub heads: Vec<(String, String, String)>,
    pub pulled_in: BTreeSet<String>,
    pub held_back: BTreeMap<String, Reason>,
    pub graph: Vec<CommitWithParents>,
    pub rebuild_plan: Vec<CommitWithParents>,
    pub all_infected: BTreeSet<String>,
    pub malicious_oids: BTreeSet<String>,
    pub arrived_oids: BTreeSet<String>,
    pub unconfirmed: Vec<String>,
    pub remove_in: BTreeMap<Version, BTreeSet<String>>,
    pub unplaced: BTreeSet<Version>,
    /// The paths of the arrived files taken out.
    pub arrived_paths: BTreeSet<SurrogateText>,
    pub signing: SigningStatus,
    pub configured: (String, String),
    pub committer: (String, String),
    pub leases: BTreeMap<String, Option<String>>,
    pub oldest: String,
}

/// Each branch's remote head, and the branches held back with why.
type RemoteHeads = (BTreeMap<String, Option<String>>, BTreeMap<String, Reason>);

/// Each infected commit with its payload paths, keyed by commit.
fn by_commit(ordered: &[(String, Vec<SurrogateText>)]) -> BTreeMap<String, Vec<SurrogateText>> {
    ordered.iter().cloned().collect()
}

/// Check what the rebuild needs, or refuse.
#[allow(clippy::result_large_err)]
pub fn check_heads(at: &At<'_, '_, '_>, plan: &mut Plan<'_>, history: &History<'_>, settled: &SettledArrivals) -> Result<Checked, AmendOutcome> {
    let (run, display) = (at.run, at.run.display);
    let refuse = |plan: &Plan<'_>, cause: Cause, detail: &str| plan.refuse(display, cause, detail);
    let infected = by_commit(&plan.infected);
    let still_carries = |treeish: &str, path: &SurrogateText| (at.survives)(treeish, path).is_some();
    let merged = merge_payload(at.objects, &infected, &by_commit(&plan.sweep_payload), &still_carries);
    let substituted: Vec<String> = plan.substitutes.by_path.values().map(|(former, _)| former.clone()).collect();
    let purge_holders: BTreeMap<SurrogateText, Vec<String>> = plan.purge_holders.iter().map(|(path, commits)| (path.clone(), commits.iter().cloned().collect())).collect();
    let clean_checks: BTreeMap<SurrogateText, &dyn Fn(&str) -> bool> = plan.clean.iter().map(|(path, step)| (path.clone(), &*step.carries as &dyn Fn(&str) -> bool)).collect();
    let clean_commits: Vec<String> = plan.clean_shas.iter().cloned().collect();
    let (mut malicious_oids, mut unread_versions) = payload_blobs(at.objects, &plan.removals.blobs, &substituted, &purge_holders, &clean_checks, &clean_commits, merged);
    malicious_oids.retain(|oid| !plan.shared_contents.contains_key(oid) && !plan.kept.values().any(|kept| kept.blobs.contains(oid)));
    let (arrived_oids, unread_arrived) = arrived_versions(at.objects, &infected, &malicious_oids);
    unread_versions.extend(unread_arrived);
    let mut all_infected: BTreeSet<String> = infected.keys().cloned().collect();
    for commits in [&plan.clean_shas, &plan.removals.commits, &plan.substitutes.commits, &plan.purges.commits] {
        all_infected.extend(commits.iter().cloned());
    }
    all_infected.extend(plan.uncharacterized.keys().cloned());
    all_infected.extend(history.payloads.take_out.values().flatten().cloned());
    malicious_oids.extend(all_infected.iter().cloned());
    let listed: Vec<String> = all_infected.iter().cloned().collect();
    let Some(heads) = branches_carrying_any(at.reading, &listed) else { return Err(refuse(plan, Cause::HistoryUnreadable, "the branches that reach the payload")) };
    if heads.is_empty() {
        return Err(refuse(plan, Cause::CommitOnNoBranch, &listed.iter().map(|sha| short(sha)).collect::<Vec<_>>().join(", ")));
    }
    let covered: BTreeSet<String> = heads.iter().map(|(name, _, _)| name.clone()).collect();
    let pulled_in: BTreeSet<String> = history.heads_now.as_ref().map(|now| covered.difference(now).cloned().collect()).unwrap_or_default();
    let clean_check = |path: &SurrogateText| {
        let (plan, carries) = (&*plan, plan.clean[path].carries.clone());
        move |treeish: &str, at_path: &SurrogateText| if plan.keeps_text(at_path, treeish) { Some(false) } else { carries_in(at.objects, treeish, at_path, &*carries) }
    };
    let clean_fns: Vec<(SurrogateText, OwnedPathCheck<'_>)> = plan.clean.keys().map(|path| (path.clone(), Box::new(clean_check(path)) as OwnedPathCheck<'_>)).collect();
    let held_fns: Vec<(SurrogateText, OwnedPathCheck<'_>)> = plan
        .removals
        .blobs
        .iter()
        .map(|(path, oid)| (path.clone(), oid.clone()))
        .chain(plan.substitutes.by_path.iter().map(|(path, (former, _))| (path.clone(), former.clone())))
        .map(|(path, oid)| (path, Box::new(move |treeish: &str, at_path: &SurrogateText| holds(at.objects, treeish, at_path, &oid)) as OwnedPathCheck<'_>))
        .collect();
    let purge_fn = |treeish: &str, at_path: &SurrogateText| judged((at.survives)(treeish, at_path).as_deref());
    let mut checks: Vec<(SurrogateText, PathCheck<'_>)> = clean_fns.iter().chain(&held_fns).map(|(path, check)| (path.clone(), &**check as PathCheck<'_>)).collect();
    checks.extend(plan.purges.paths.iter().map(|path| (path.clone(), &purge_fn as PathCheck<'_>)));
    let (off_plan, unread_branches) = branches_left(at.plan_repo, &checks, &covered);
    if !off_plan.is_empty() {
        return Err(refuse(plan, Cause::PayloadStillReachable, &names_that_fit(&off_plan, DETAIL_ROOM)));
    }
    let mut unconfirmed: Vec<String> = plan.unread.clone();
    unconfirmed.extend(unread_versions);
    unconfirmed.extend(unread_branches);
    let tips: Vec<String> = heads.iter().map(|(_, tip, _)| tip.clone()).collect();
    let Some(graph) = ordered_graph(run.git, run.repo, &tips) else { return Err(refuse(plan, Cause::HistoryUnreadable, "the history to rewrite")) };
    let rebuild_plan = commits_to_rebuild(&graph, &all_infected);
    let in_the_rewrite: BTreeSet<String> = rebuild_plan.iter().map(|(sha, _)| sha.clone()).collect();
    let uncovered: Vec<String> = all_infected.iter().filter(|sha| !in_the_rewrite.contains(*sha)).map(|sha| short(sha)).collect();
    if !uncovered.is_empty() {
        return Err(refuse(plan, Cause::CommitOnNoBranch, &uncovered.join(", ")));
    }
    let oldest = rebuild_plan[0].0.clone();
    let (mut remove_in, mut unplaced) = (BTreeMap::new(), BTreeSet::new());
    for (version, forms) in taken_forms(plan, settled) {
        match commits_after(at.objects, &rebuild_plan, &forms) {
            None => {
                unconfirmed.push(format!("which copies of {} came with the malware", version.0.with_surrogates_replaced()));
                unplaced.insert(version);
            }
            Some(allowed) => {
                remove_in.insert(version, allowed);
            }
        }
    }
    for key in history.payloads.take_out.keys() {
        remove_in.insert(key.clone(), in_the_rewrite.clone());
    }
    let plan_commits: Vec<String> = rebuild_plan.iter().map(|(sha, _)| sha.clone()).collect();
    let keys = run.github.signing_keys;
    let mut signing = signing_status(run.git, run.scratch, run.operator_context.unwrap_or(run.repo), any_signed(run.git, run.repo, &plan_commits), Some(&|| keys()));
    let Some(configured) = committer_identity(run.git, run.repo) else { return Err(refuse(plan, Cause::NoCommitterIdentity, "")) };
    let committer = publishing_identity(&configured, run.token, run.github.account);
    if committer != configured {
        signing = signer_pinned(signing, &configured);
    }
    let (leases, held_back) = remote_heads(at, plan, &heads, &pulled_in)?;
    let arrived_paths = settled.arrived(plan).into_keys().collect();
    Ok(Checked { arrived_paths, heads, pulled_in, held_back, graph, rebuild_plan, all_infected, malicious_oids, arrived_oids, unconfirmed, remove_in, unplaced, signing, configured, committer, leases, oldest })
}

/// Each arrived file version taken out with the delivery commits it came in.
fn taken_forms(plan: &Plan<'_>, settled: &SettledArrivals) -> BTreeMap<Version, Vec<String>> {
    let mut forms = BTreeMap::new();
    for (sha, paths) in &plan.taken_from {
        for path in paths {
            if let Some(blob) = plan.merge_taken.blobs.get(path) {
                forms.insert((path.clone(), blob.clone()), vec![sha.clone()]);
            }
        }
    }
    forms.extend(settled.forms.iter().map(|(version, commits)| (version.clone(), commits.clone())));
    forms
}

#[allow(clippy::result_large_err)]
/// Read each branch's remote head, holding back a branch the rewrite pulled in whose remote cannot be read or is ahead, or refuse.
fn remote_heads(at: &At<'_, '_, '_>, plan: &Plan<'_>, heads: &[(String, String, String)], pulled_in: &BTreeSet<String>) -> Result<RemoteHeads, AmendOutcome> {
    let (run, display) = (at.run, at.run.display);
    let mut leases = BTreeMap::new();
    for (name, _, _) in heads.iter().filter(|(name, _, _)| !pulled_in.contains(name)) {
        let Some(head) = (run.github.remote_head)(name) else { return Err(plan.refuse(display, Cause::RemoteBranchUnreadable, name)) };
        leases.insert(name.clone(), head);
    }
    let mut held_back = BTreeMap::new();
    for name in pulled_in {
        match (run.github.remote_head)(name) {
            None => {
                held_back.insert(name.clone(), Reason::with(Cause::RemoteBranchUnreadable, name, ""));
            }
            Some(head) => {
                leases.insert(name.clone(), head);
            }
        }
    }
    let mut ahead: BTreeMap<String, Option<bool>> = BTreeMap::new();
    for (name, tip, _) in heads {
        let Some(Some(lease)) = leases.get(name) else { continue };
        let mut answer = is_ancestor(at.objects, lease, tip);
        if answer.is_none() && commit_named(at.objects, lease).is_empty() {
            answer = Some(false);
        }
        ahead.insert(name.clone(), answer);
    }
    for (name, answer) in &ahead {
        if pulled_in.contains(name) && *answer != Some(true) {
            let cause = if answer.is_none() { Cause::HistoryUnreadable } else { Cause::LocalMissingRemoteCommits };
            held_back.insert(name.clone(), Reason::with(cause, name, ""));
        }
    }
    let unknown: Vec<String> = ahead.iter().filter(|(name, answer)| answer.is_none() && !held_back.contains_key(*name)).map(|(name, _)| format!("branch {name}")).collect();
    if !unknown.is_empty() {
        return Err(plan.refuse(display, Cause::HistoryUnreadable, &unknown.join(", ")));
    }
    let behind: Vec<String> = ahead.iter().filter(|(name, answer)| **answer == Some(false) && !held_back.contains_key(*name)).map(|(name, _)| name.clone()).collect();
    if !behind.is_empty() {
        return Err(plan.refuse(display, Cause::LocalMissingRemoteCommits, &behind.join(", ")));
    }
    Ok((leases, held_back))
}
