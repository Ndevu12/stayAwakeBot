//! Rebuilds each commit of a graph with the payload taken out of every infected commit and every
//! commit after it, blocking a commit that cannot be made clean and every descendant of it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::commit_steps::{KeptIn, RepairLimits, inherited, introduced, removals_at, repairs_at};
use super::{GraphCommit, Rebuild};
use crate::calls::REV_PARSE_REVISION;
use crate::governed::text_of;
use crate::history::GitRepo;
use crate::history::reads::{Entry, ObjectReads};
use crate::write::amend::Refused;
use crate::write::replacement::carried_forward::{Corrections, RemovalSteps, carried_forward};
use crate::write::replacement::{Replacement, StillCarries, short, shown};
use crate::{Git, Request};

/// Writes a commit anew from its old id, its tree and its rebuilt parents, giving its new id.
pub type WriteCommit<'w> = dyn FnMut(&str, &str, &[String]) -> Result<String, Refused> + 'w;

/// What a rebuild is given besides the graph: replacements, the payload check, removal steps,
/// commits known unrepairable, proven payload blobs, where each repair's check applies and where a file keeps its text.
#[derive(Default)]
pub struct RebuildInputs<'a> {
    pub replacements: BTreeMap<String, Result<Replacement, Refused>>,
    pub still_carries: Option<StillCarries<'a>>,
    pub steps: RemovalSteps<'a>,
    pub remove_in: BTreeMap<(SurrogateText, String), BTreeSet<String>>,
    pub pre_blocked: BTreeMap<String, (String, String)>,
    pub proven: BTreeMap<SurrogateText, BTreeSet<String>>,
    pub clean_in: RepairLimits<'a>,
    pub kept_in: KeptIn,
}

/// Rebuild the commits of `graph`, parents first, with the payload taken out, writing each through
/// `write_commit`. Gives the rebuild, each commit that could not be rebuilt in `blocked`.
pub fn rebuild_without_payload(git: &Git, scratch: &Scratch, repo: &Path, graph: &[GraphCommit], inputs: &RebuildInputs, write_commit: &mut WriteCommit<'_>) -> Rebuild {
    let objects = GitRepo::new(repo, git, None);
    let mut rebuild = Rebuild { blocked: inputs.pre_blocked.clone(), ..Rebuild::default() };
    let mut corrections_of: BTreeMap<String, Corrections> = BTreeMap::new();
    for (commit, parents) in graph {
        let inherited_block = parents.iter().find_map(|parent| rebuild.blocked.get(parent).cloned());
        if rebuild.blocked.contains_key(commit) || inherited_block.is_some() {
            if let Some(block) = inherited_block {
                rebuild.blocked.entry(commit.clone()).or_insert(block);
            }
            continue;
        }
        let block = |kind: &str, path: &SurrogateText| (kind.to_string(), blocked_reason(kind, commit, path));
        let mut corrections = inherited(&corrections_of, parents);
        let replacement = inputs.replacements.get(commit);
        if let Some(replacement) = replacement {
            let replacement = match replacement {
                Ok(replacement) => replacement,
                Err(refused) => {
                    rebuild.blocked.insert(commit.clone(), (refused.kind.to_string(), refused.reason.clone()));
                    continue;
                }
            };
            if let Err(path) = carry_plan(&objects, commit, &replacement.plan, &mut corrections) {
                rebuild.blocked.insert(commit.clone(), block("unreadable", &path));
                continue;
            }
        } else {
            match introduced(git, scratch, repo, commit, parents, &inputs.proven, &corrections, &rebuild.mapping) {
                Err((kind, path)) => {
                    rebuild.blocked.insert(commit.clone(), block(kind, &path));
                    continue;
                }
                Ok(found) => {
                    for (path, blob, entry) in found {
                        corrections.entry(path).or_default().insert(blob, entry);
                    }
                }
            }
        }
        corrections_of.insert(commit.clone(), corrections.clone());
        let steps = RemovalSteps {
            remove: removals_at(&objects, commit, &inputs.steps.remove, &inputs.remove_in),
            clean: repairs_at(commit, &inputs.steps.clean, &inputs.clean_in, &inputs.kept_in),
            ..inputs.steps.clone()
        };
        let mut tree = None;
        if !corrections.is_empty() || !steps.is_empty() {
            match carried_forward(git, scratch, repo, commit, &corrections, inputs.still_carries, &steps) {
                Err((kind, path)) => {
                    rebuild.blocked.insert(commit.clone(), block(kind, &path));
                    continue;
                }
                Ok(None) => {
                    let reason = format!("{}: the correction could not be carried into this commit", short(commit));
                    rebuild.blocked.insert(commit.clone(), ("not-applied".to_string(), reason));
                    continue;
                }
                Ok(Some(written)) => tree = Some(written),
            }
        }
        let tree = tree.unwrap_or_else(|| text_of(git, &Request::new(Some(repo), REV_PARSE_REVISION.with(&[&format!("{commit}^{{tree}}")]))));
        if tree.is_empty() {
            rebuild.blocked.insert(commit.clone(), ("write".to_string(), format!("{}: its tree could not be read", short(commit))));
            continue;
        }
        let rebuilt_parents: Vec<String> = parents.iter().map(|parent| rebuild.tip(parent)).collect();
        match write_commit(commit, &tree, &rebuilt_parents) {
            Ok(new) if !new.is_empty() => {
                rebuild.mapping.insert(commit.clone(), new);
                if replacement.is_some() { rebuild.replaced.push(commit.clone()) } else { rebuild.carried.push(commit.clone()) }
            }
            Ok(_) => {
                rebuild.blocked.insert(commit.clone(), ("write".to_string(), format!("{}: ", short(commit))));
            }
            Err(refused) => {
                let kind = if refused.kind.is_empty() { "write" } else { refused.kind };
                rebuild.blocked.insert(commit.clone(), (kind.to_string(), format!("{}: {}", short(commit), refused.reason)));
            }
        }
    }
    rebuild
}

/// Record, for each path a replacement plans, the entry that replaces the version the commit holds.
/// Gives the path git could not read, if any.
fn carry_plan(objects: &GitRepo<'_>, commit: &str, plan: &[(SurrogateText, Option<Entry>)], corrections: &mut Corrections) -> Result<(), SurrogateText> {
    for (path, entry) in plan {
        let current = objects.entry_at(commit, path).ok_or_else(|| path.clone())?;
        if let Some(current) = current {
            corrections.entry(path.clone()).or_default().insert(current.oid, entry.clone());
        }
    }
    Ok(())
}

/// Write why a commit is blocked, for each kind main names.
fn blocked_reason(kind: &str, commit: &str, path: &SurrogateText) -> String {
    let (commit, path) = (short(commit), shown(path));
    match kind {
        "changed-downstream" => format!("{commit} changed {path} and it still carries the payload — that commit needs its own finding"),
        "unreadable" => format!("{commit}: {path} could not be read"),
        "conflicted" => format!("{commit} merges versions of {path} that git cannot combine on its own"),
        "baseline-carries-payload" => format!("{path} already carries the payload before {commit}"),
        _ => format!("{commit} has no earlier version of {path} to put back"),
    }
}
