//! Names the processes a stop never touches, saw's own and every one above it, and the account whose
//! processes saw may stop without having identified their code.

use std::collections::{BTreeMap, BTreeSet};

use super::listing::parent_map;
use super::program_gone::maps_the_hosts_root;
#[cfg(unix)]
use crate::account::{acting_for, effective_user_id, user_id};
use crate::env::Environment;

/// The most parents followed up from saw's own process.
const MOST_PARENTS: usize = 64;

/// The processes a stop never touches: saw's own, every process above it, and the first process.
/// None when the process table read is not this process's own, and then nothing may be stopped.
pub fn saws_own_processes() -> Option<BTreeSet<u32>> {
    super::hold::proc_is_this_processes().then(|| own_and_parents(crate::programs::process_id(), &parent_map()))
}

/// The processes a stop never touches, read from a process and a map of each process to its parent.
pub fn own_and_parents(own: u32, parents: &BTreeMap<u32, u32>) -> BTreeSet<u32> {
    let mut kept = BTreeSet::from([1, own]);
    let mut current = own;
    for _ in 0..MOST_PARENTS {
        match parents.get(&current) {
            Some(parent) if !kept.contains(parent) => {
                kept.insert(*parent);
                current = *parent;
            }
            _ => break,
        }
    }
    kept
}

/// The account saw acts for, none for root or one that cannot be told.
#[cfg(unix)]
pub fn account_saw_acts_for(env: &Environment) -> Option<i64> {
    if !maps_the_hosts_root() {
        return None;
    }
    if effective_user_id() != 0 {
        return Some(i64::from(user_id()));
    }
    acting_for(env).and_then(|operator| operator.uid).filter(|uid| *uid > 0).map(i64::from)
}

/// The account saw acts for, none on a system without account ids.
#[cfg(not(unix))]
pub fn account_saw_acts_for(_env: &Environment) -> Option<i64> {
    let _ = maps_the_hosts_root;
    None
}
