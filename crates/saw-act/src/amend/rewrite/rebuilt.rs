//! The commits rebuilt without the payload, each branch kept or set aside by what its rebuild lost,
//! and the proof that no delivered branch still reaches the payload.

use std::collections::{BTreeMap, BTreeSet};

use saw_git::write::amend::{Refused, discarded_delta, replacement_commit, rewrite_commit};
use saw_git::write::rebuild::{Rebuild, RebuildInputs, rebuild_without_payload};
use saw_git::write::replacement::{Replacement, StillCarries};
use saw_model::fix_report::amend_outcome::{AmendOutcome, BranchResult, Reason};
use saw_model::fix_report::cause::Cause;
use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::OlderWorkBlocked;
use super::checks::Checked;
use super::git_repairs::GitRepairs;
use super::past::History;
use super::plan_state::{At, Plan, short};
use super::verified::verify_rewrite;
use crate::amend::plan::checkout_in_the_way;

/// The rebuild and what it leaves to deliver: the branches kept, those set aside, the new tips and what remains unconfirmed.
pub struct Rebuilt {
    pub checked: Checked,
    pub rebuild: Rebuild,
    pub replacements: BTreeMap<String, Replacement>,
    pub recovered_paths: BTreeSet<SurrogateText>,
    pub deliverable: Vec<(String, String, String)>,
    pub isolated: Vec<BranchResult>,
    pub new_tips: BTreeMap<String, String>,
    pub delivered_reach: BTreeSet<String>,
    pub delivered_infected: Vec<String>,
    pub payload_paths: BTreeSet<SurrogateText>,
    pub arrived_on: Vec<String>,
    /// Where the branches still hold the content of a file taken out.
    pub copies_left: Vec<String>,
    pub rewritten_partly: (BTreeSet<String>, BTreeSet<String>),
    /// The commits rebuilt under an author line other than the one they record.
    pub author_changed: BTreeSet<String>,
}

/// The cause a commit's refusal kind reports.
pub fn cause_of_refusal(kind: &str) -> Cause {
    match kind {
        "conflicted" => Cause::MergeWouldNotResolve,
        "shape" | "unnamed" => Cause::CommitShapeNotModelled,
        "submodule" => Cause::PayloadInASubmodule,
        "not-applied" => Cause::ReplacementDidNotApply,
        "headers" | "message-encoding" => Cause::CommitRecordsMoreThanAReplacementCarries,
        "baseline-carries-payload" => Cause::PayloadPredatesThisCommit,
        "changed-downstream" => Cause::PayloadChangedAfterThisCommit,
        "replacement-loses-more" => Cause::ReplacementLosesMoreThanThePayload,
        "unreadable" => Cause::HistoryUnreadable,
        _ => Cause::ReplacementNotWritten,
    }
}

/// Paths a rebuild lost, as text.
fn lost_paths(lost: Vec<Vec<u8>>) -> Vec<SurrogateText> {
    lost.iter().map(|path| decoded(path)).collect()
}

/// Write each swept merge's replacement, noting the ones that could not be written.
fn replacements(at: &At<'_, '_, '_>, plan: &Plan<'_>, checked: &Checked, blocked: &mut BTreeMap<String, (String, String)>) -> (BTreeMap<String, Replacement>, BTreeSet<SurrogateText>) {
    let run = at.run;
    let signing = checked.signing.rewrite_signing();
    let still_carries = |treeish: &str, path: &SurrogateText| (at.survives)(treeish, path).is_some();
    let committer = (checked.committer.0.as_str(), checked.committer.1.as_str());
    let (mut written, mut recovered) = (BTreeMap::new(), BTreeSet::new());
    for (sha, paths) in &plan.infected {
        if plan.handled_blocked.contains(sha) || paths.iter().all(|path| plan.purges.paths.contains(path)) {
            continue;
        }
        let replacement = match replacement_commit(run.git, run.scratch, run.repo, sha, paths, &signing, Some(&still_carries as StillCarries), Some(committer)) {
            Ok(replacement) => replacement,
            Err(Refused { kind, reason }) => {
                blocked.insert(sha.clone(), (kind.to_string(), if reason.is_empty() { short(sha) } else { reason }));
                continue;
            }
        };
        let Some(lost) = discarded_delta(run.git, run.repo, sha, &replacement.commit) else {
            blocked.insert(sha.clone(), ("unreadable".into(), format!("{}: what it keeps could not be read", short(sha))));
            continue;
        };
        let mut beyond: Vec<String> = lost_paths(lost).into_iter().filter(|path| !paths.contains(path)).map(|path| path.with_surrogates_replaced()).collect();
        if !beyond.is_empty() {
            beyond.sort();
            beyond.truncate(5);
            blocked.insert(sha.clone(), ("replacement-loses-more".into(), beyond.join(", ")));
            continue;
        }
        recovered.extend(replacement.recovered.iter().cloned());
        written.insert(sha.clone(), replacement);
    }
    (written, recovered)
}

/// Rebuild the history without the payload and check what it delivers, refusing or stopping at older versions that would block it.
pub fn rebuild<'a>(at: &At<'_, '_, '_>, plan: &mut Plan<'a>, history: &History<'a>, mut checked: Checked) -> Result<Result<Rebuilt, AmendOutcome>, OlderWorkBlocked> {
    let (run, display) = (at.run, at.run.display);
    let mut blocked_commits = plan.uncharacterized.clone();
    let (written, recovered_paths) = replacements(at, plan, &checked, &mut blocked_commits);
    let delivered_paths: BTreeSet<SurrogateText> = plan.infected.iter().flat_map(|(_, paths)| paths.iter().cloned()).collect();
    let repairs = GitRepairs::new(plan, history);
    let still_carries = |treeish: &str, path: &SurrogateText| (at.survives)(treeish, path).is_some();
    let inputs = RebuildInputs {
        replacements: written.iter().map(|(sha, replacement)| (sha.clone(), Ok(replacement.clone()))).collect(),
        still_carries: Some(&still_carries),
        steps: repairs.steps(plan),
        remove_in: checked.remove_in.clone(),
        pre_blocked: blocked_commits,
        proven: plan.proven.iter().filter(|(path, _)| delivered_paths.contains(*path) && !plan.substitutes.by_path.contains_key(*path) && !plan.purges.paths.contains(*path)).map(|(path, versions)| (path.clone(), versions.clone())).collect(),
        clean_in: repairs.limits(),
        kept_in: plan.kept.iter().map(|(path, kept)| (path.clone(), kept.commits.clone())).collect(),
    };
    let signing = checked.signing.rewrite_signing();
    let committer = (checked.committer.0.clone(), checked.committer.1.clone());
    let mut author_changed: BTreeSet<String> = written.iter().filter(|(_, replacement)| !replacement.keeps_its_author).map(|(sha, _)| sha.clone()).collect();
    let mut write = |sha: &str, tree: &str, parents: &[String]| {
        let rewritten = rewrite_commit(run.git, run.scratch, run.repo, sha, tree, parents, &signing, Some((&committer.0, &committer.1)))?;
        if !rewritten.keeps_its_author {
            author_changed.insert(sha.to_string());
        }
        Ok(rewritten.commit)
    };
    let rebuild = rebuild_without_payload(run.git, run.scratch, run.repo, &checked.rebuild_plan, &inputs, &mut write);
    let older = || OlderWorkBlocked(history.older_found.clone());
    if !rebuild.blocked.is_empty() && !history.older_found.is_empty() {
        return Err(older());
    }
    let new_tips: BTreeMap<String, String> = checked.heads.iter().map(|(_, tip, _)| (tip.clone(), rebuild.tip(tip))).collect();
    let payload_paths = plan.every_planned_path();
    let mut flagged = payload_paths.clone();
    flagged.extend(checked.arrived_paths.iter().cloned());
    flagged.extend(history.in_history.iter().cloned());
    let (mut deliverable, mut isolated) = (Vec::new(), Vec::new());
    for (name, tip, cas) in checked.heads.clone() {
        if checked.pulled_in.contains(&name) && !checked.held_back.contains_key(&name) {
            checked.held_back.extend(checkout_in_the_way(at.plan_repo, run.scratch, &name));
        }
        if let Some(reason) = checked.held_back.get(&name) {
            isolated.push(BranchResult { name, force_updated: false, reason: Some(reason.clone()) });
            continue;
        }
        if let Some((kind, refusal)) = rebuild.blocked.get(&tip) {
            isolated.push(BranchResult { name, force_updated: false, reason: Some(Reason::with(cause_of_refusal(kind), refusal, "")) });
            continue;
        }
        let Some(lost) = discarded_delta(run.git, run.repo, &tip, &new_tips[&tip]) else {
            isolated.push(BranchResult { name: name.clone(), force_updated: false, reason: Some(Reason::with(Cause::HistoryUnreadable, &name, "")) });
            continue;
        };
        let mut beyond: Vec<String> = lost_paths(lost).into_iter().filter(|path| !flagged.contains(path)).map(|path| path.with_surrogates_replaced()).collect();
        if !beyond.is_empty() {
            beyond.sort();
            beyond.truncate(3);
            isolated.push(BranchResult { name: name.clone(), force_updated: false, reason: Some(Reason::with(Cause::ReplayChangedUnrelatedCommits, &format!("{name}: {}", beyond.join(", ")), "")) });
            continue;
        }
        deliverable.push((name, tip, cas));
    }
    if deliverable.is_empty() {
        let reason = isolated.first().and_then(|branch| branch.reason.clone()).unwrap_or_else(|| Reason::bare(Cause::PayloadStillReachable));
        return Ok(Err(plan.refusal(display, reason, "", Vec::new())));
    }
    let rebuilt = Rebuilt { checked, rebuild, replacements: written, recovered_paths, deliverable, isolated, new_tips, delivered_reach: BTreeSet::new(), delivered_infected: Vec::new(), payload_paths, arrived_on: Vec::new(), copies_left: Vec::new(), rewritten_partly: Default::default(), author_changed };
    verify_rewrite(at, plan, history, rebuilt)
}
