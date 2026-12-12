//! Hands the objects a saw-owned repository made to the operator's repository, and confirms each
//! is there before the caller points a ref at any of them.

pub mod listing;
mod packing;

use std::path::Path;

pub use listing::{missing_objects, object_directory, reachable_objects, revisions};

use crate::programs::git::Git;
use crate::sandbox::scratch::Scratch;
use packing::Stores;

/// What a transfer carries: into the operator's repository, from a saw-owned one, every object the
/// tips reach, each object the new index stages at any stage, and nothing the known objects reach.
pub struct Carry<'a> {
    pub into: &'a Path,
    pub from: &'a Path,
    pub tips: &'a [String],
    pub staged: &'a [String],
    pub known: &'a [String],
}

/// Make every object a transfer carries present in the operator's repository. Takes the git
/// handle, the run's scratch and the transfer. Returns nothing once each object is confirmed
/// there, or why not.
pub fn adopt_objects(git: &Git, scratch: &Scratch, carry: &Carry) -> Result<(), String> {
    let wanted: Vec<String> = carry.tips.iter().chain(carry.staged).cloned().collect();
    let carried = reachable_objects(git, carry.from, &wanted, carry.known).ok_or("the new objects could not be listed")?;
    let missing = missing_objects(git, carry.into, &carried).ok_or("the operator repository could not be asked which objects it holds")?;
    if missing.is_empty() {
        return Ok(());
    }
    let operator_objects = object_directory(git, carry.into).ok_or_else(|| format!("{} has no object store", carry.into.display()))?;
    let source_objects = object_directory(git, carry.from).ok_or("the checked update's repository has no object store")?;
    let stores = Stores { source: carry.from, source_objects: &source_objects, operator_objects: &operator_objects };
    packing::pack_and_place(git, scratch, &stores, revisions(&wanted, carry.known))?;
    let still = missing_objects(git, carry.into, &missing).ok_or("the operator repository could not confirm the new objects")?;
    if !still.is_empty() {
        return Err(format!("{} new object(s) did not reach the operator repository", still.len()));
    }
    Ok(())
}
