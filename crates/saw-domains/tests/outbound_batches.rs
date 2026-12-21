//! Tests for splitting the versions a push check reads into scan batches that hold each path once.

use saw_domains::outbound::{PATHS_PER_BATCH, batches};
use saw_git::pushed::{Introduced, Role};

fn version(path: &str, oid: &str) -> Introduced {
    Introduced { path: path.into(), oid: oid.into(), link: false, commit: String::new(), role: Role::NewWork, executable: false }
}

fn shown(split: &[Vec<Introduced>]) -> Vec<Vec<String>> {
    split.iter().map(|batch| batch.iter().map(|entry| format!("{}@{}", entry.path.with_surrogates_replaced(), entry.oid)).collect()).collect()
}

#[test]
fn a_path_seen_again_goes_into_a_later_batch_than_its_last_one() {
    let queue = [version("a", "1"), version("b", "1"), version("a", "2"), version("c", "1"), version("a", "3"), version("b", "2")];
    assert_eq!(shown(&batches(&queue)), vec![vec!["a@1", "b@1", "c@1"], vec!["a@2", "b@2"], vec!["a@3"]]);
}

#[test]
fn a_full_batch_takes_no_more_versions() {
    let queue: Vec<Introduced> = (0..PATHS_PER_BATCH + 1).map(|index| version(&format!("p{index}"), "1")).collect();
    let split = batches(&queue);
    assert_eq!(split.iter().map(Vec::len).collect::<Vec<_>>(), vec![PATHS_PER_BATCH, 1]);
}

#[test]
fn no_versions_make_no_batches() {
    assert!(batches(&[]).is_empty());
}
