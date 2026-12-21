//! Splits the versions a push check reads into scan batches that hold each path once.

use std::collections::HashMap;

use saw_git::pushed::Introduced;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// The most versions one scan batch holds.
pub const PATHS_PER_BATCH: usize = 64;

/// Split versions into batches that hold each path once, each version in the first batch after the
/// last one holding its path that still has room. Gives the batches in order.
pub fn batches(queue: &[Introduced]) -> Vec<Vec<Introduced>> {
    let mut out: Vec<Vec<Introduced>> = Vec::new();
    let mut open_batches: Vec<usize> = Vec::new();
    let mut last_batch: HashMap<&SurrogateText, usize> = HashMap::new();
    for entry in queue {
        let after = last_batch.get(&entry.path).copied();
        let at = open_batches.partition_point(|index| after.is_some_and(|last| *index <= last));
        let index = if at < open_batches.len() {
            let index = open_batches[at];
            out[index].push(entry.clone());
            if out[index].len() >= PATHS_PER_BATCH {
                open_batches.remove(at);
            }
            index
        } else {
            out.push(vec![entry.clone()]);
            if PATHS_PER_BATCH > 1 {
                open_batches.push(out.len() - 1);
            }
            out.len() - 1
        };
        last_batch.insert(&entry.path, index);
    }
    out
}
