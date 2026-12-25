//! Gives the tree a commit should have recorded: its own tree, with only the flagged paths put back
//! to their clean version or removed.

pub mod baseline;
pub mod carried_forward;
pub mod corrected_tree;

use std::collections::BTreeSet;
use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::Git;
use crate::history::GitRepo;
use crate::history::reads::{Entry, GITLINK_MODE, ObjectReads};
use crate::write::amend::Refused;
use baseline::merge_baseline;
use corrected_tree::{not_applied, write_corrected};

/// Judges whether the content a commit or tree holds at a path still carries the payload.
pub type StillCarries<'a> = &'a dyn Fn(&str, &SurrogateText) -> bool;

/// A corrected tree, the commit written with it once there is one, and what was decided per path:
/// the entry put back, or None where the path is removed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Replacement {
    pub tree: String,
    pub commit: String,
    /// Whether the commit has the author line of the one it replaces.
    pub keeps_its_author: bool,
    pub plan: Vec<(SurrogateText, Option<Entry>)>,
    pub reverted: Vec<SurrogateText>,
    pub removed: Vec<SurrogateText>,
    pub recovered: Vec<SurrogateText>,
}

/// Give `commit`'s recorded tree with each flagged path put back to its clean version, or removed
/// when no parent held it, or why there is no clean version to restore.
pub fn replacement_tree(git: &Git, scratch: &Scratch, repo: &Path, commit: &str, flagged_paths: &[SurrogateText], still_carries: Option<StillCarries>) -> Result<Replacement, Refused> {
    let flagged: BTreeSet<&SurrogateText> = flagged_paths.iter().filter(|path| path.as_str() != Some("")).collect();
    if flagged.is_empty() {
        return Err(refused("unnamed", "no path was named to replace".into()));
    }
    let objects = GitRepo::new(repo, git, None);
    let unread = |subject: &str| refused("unreadable", format!("{subject} could not be read at {}", short(commit)));
    let entry = |treeish: &str, path: &SurrogateText| objects.entry_at(treeish, path).ok_or_else(|| unread(&shown(path)));
    let parents = objects.parents(commit).ok_or_else(|| unread("its parents"))?;
    let (baseline, conflicted) = merge_baseline(git, scratch, repo, &parents);
    let (mut plan, mut recovered) = (Vec::new(), Vec::new());
    for path in flagged {
        let named = shown(path);
        if conflicted.contains(path) {
            return Err(refused("conflicted", format!("git could not merge {named} on its own, so there is no clean version of it to restore")));
        }
        if entry(commit, path)?.is_some_and(|recorded| recorded.mode == GITLINK_MODE) {
            return Err(refused("submodule", format!("{named} is a submodule")));
        }
        let mut clean = match &baseline { Some(baseline) => entry(baseline, path)?, None => None };
        let mut from_parent = None;
        if clean.is_none() && baseline.is_some() {
            from_parent = first_parent_holding(&parents, path, &entry)?;
            clean = match &from_parent { Some(parent) => entry(parent, path)?, None => None };
        }
        if let Some(clean) = clean {
            if clean.mode == GITLINK_MODE {
                return Err(refused("submodule", format!("{named} is a submodule in the clean version")));
            }
            let source = from_parent.as_deref().or(baseline.as_deref()).unwrap_or_default();
            if still_carries.is_some_and(|carries| carries(source, path)) {
                return Err(refused("baseline-carries-payload", named));
            }
            if from_parent.is_some() {
                recovered.push(path.clone());
            }
            plan.push((path.clone(), Some(clean)));
            continue;
        }
        if first_parent_holding(&parents, path, &entry)?.is_some() {
            return Err(refused("shape", format!("{named} came from a parent and has no clean version to restore")));
        }
        plan.push((path.clone(), None));
    }
    let zero = "0".repeat(parents.first().map_or(commit.len(), String::len));
    let tree = write_corrected(git, scratch, repo, commit, &plan, &zero).ok_or_else(|| refused("write", "the corrected tree could not be written".into()))?;
    let untouched = not_applied(&objects, &tree, &plan);
    if !untouched.is_empty() {
        let named: Vec<String> = untouched.iter().map(shown).collect();
        return Err(refused("not-applied", format!("the correction did not take effect at {}", named.join(", "))));
    }
    let reverted = plan.iter().filter(|(_, entry)| entry.is_some()).map(|(path, _)| path.clone()).collect();
    let removed = plan.iter().filter(|(_, entry)| entry.is_none()).map(|(path, _)| path.clone()).collect();
    Ok(Replacement { tree, commit: String::new(), keeps_its_author: true, plan, reverted, removed, recovered })
}

/// Give the first parent that holds something at `path`, None when none does.
fn first_parent_holding<F>(parents: &[String], path: &SurrogateText, entry: &F) -> Result<Option<String>, Refused>
where
    F: Fn(&str, &SurrogateText) -> Result<Option<Entry>, Refused>,
{
    for parent in parents {
        if entry(parent, path)?.is_some() {
            return Ok(Some(parent.clone()));
        }
    }
    Ok(None)
}

fn refused(kind: &'static str, reason: String) -> Refused {
    Refused { kind, reason }
}

/// Give the first twelve characters of a commit id.
pub(crate) fn short(commit: &str) -> String {
    commit.chars().take(12).collect()
}

/// Give a path's text with each lone surrogate replaced.
pub(crate) fn shown(path: &SurrogateText) -> String {
    path.as_replaced_str().into_owned()
}
