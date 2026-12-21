//! Rebuilds history from the oldest infected commit to the branch tips, each commit keeping its own
//! recorded tree with the correction carried forward into it.

pub mod commit_steps;
pub mod without_payload;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use saw_utils::program_text::decoded_text;

use crate::calls::REV_LIST_GRAPH;
use crate::governed::{fed, output_of};
use crate::Git;

pub use without_payload::{RebuildInputs, rebuild_without_payload};

/// A commit and its parents.
pub type GraphCommit = (String, Vec<String>);

/// What a rebuild produced: each rebuilt commit's new id, each blocked commit's `(kind, refusal)`,
/// and the rebuilt commits replaced or carried forward.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rebuild {
    pub mapping: BTreeMap<String, String>,
    pub blocked: BTreeMap<String, (String, String)>,
    pub replaced: Vec<String>,
    pub carried: Vec<String>,
}

impl Rebuild {
    /// Give the commit a tip was rebuilt as, the tip itself when it was not.
    pub fn tip(&self, old_tip: &str) -> String {
        self.mapping.get(old_tip).cloned().unwrap_or_else(|| old_tip.to_string())
    }
}

/// List every commit the tips reach with its parents, each parent before its children, or none if
/// git could not walk the graph.
pub fn ordered_graph(git: &Git, repo: &Path, tips: &[String]) -> Option<Vec<GraphCommit>> {
    if tips.is_empty() {
        return Some(Vec::new());
    }
    let listed = output_of(git, &fed(repo, REV_LIST_GRAPH.call(), tips.iter().map(|tip| format!("{tip}\n")).collect::<String>().into_bytes()))?;
    Some(decoded_text(&listed).lines().filter_map(|line| {
        let mut ids = line.split_whitespace().map(String::from);
        Some((ids.next()?, ids.collect()))
    }).collect())
}

/// List the commits that must be written anew: an infected one, or one whose parent moved. Every
/// commit before the earliest infected one keeps its identity.
pub fn commits_to_rebuild(graph: &[GraphCommit], infected: &BTreeSet<String>) -> Vec<GraphCommit> {
    let mut moving: BTreeSet<&String> = BTreeSet::new();
    let mut plan = Vec::new();
    for (commit, parents) in graph {
        if infected.contains(commit) || parents.iter().any(|parent| moving.contains(parent)) {
            moving.insert(commit);
            plan.push((commit.clone(), parents.clone()));
        }
    }
    plan
}
