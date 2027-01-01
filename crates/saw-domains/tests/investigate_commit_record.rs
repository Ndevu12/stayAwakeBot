//! Tests for reading a raw commit object: every parent kept, and each line that cannot be read named.

use saw_domains::investigate::analyse::commit_record::commit_record;

const PARENT: &str = "parent 1111111111111111111111111111111111111111";

#[test]
fn an_author_with_no_name_is_read_with_its_time() {
    let raw = format!("tree 2222222222222222222222222222222222222222\n{PARENT}\nauthor <ada@example.test> 1735689600 +0000\ncommitter A <a@example.test> 1735689600 +0000\n\nstart\n");
    let record = commit_record(raw.as_bytes());
    assert_eq!((record.facts.parents.len(), record.facts.author.as_str(), record.unreadable.len()), (1, "", 0), "case 1");
    assert_eq!(record.facts.author_time, "2025-01-01T00:00:00+00:00", "case 1");
}

#[test]
fn a_time_past_any_date_keeps_the_parents_and_names_the_line() {
    let raw = format!("tree 2222222222222222222222222222222222222222\n{PARENT}\nauthor A <a@example.test> 170141183460469231731687303715884105727 +0000\ncommitter A <a@example.test> 1735689600 +0000\n\nstart\n");
    let record = commit_record(raw.as_bytes());
    assert_eq!((record.facts.parents.len(), record.unreadable.clone()), (1, vec!["author line"]), "case 1");
    let unsigned = commit_record(format!("tree 2222222222222222222222222222222222222222\n{PARENT}\n\nstart\n").as_bytes());
    assert_eq!((unsigned.facts.parents.len(), unsigned.unreadable), (1, vec!["author line", "committer line"]), "case 2");
}
