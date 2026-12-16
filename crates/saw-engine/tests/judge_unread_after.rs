//! Tests for what is added to a judgement after it was judged: more of the subject unread, and
//! the sentence naming a payload its history stores.

use std::collections::HashMap;

use saw_engine::judge::{Evidence, Judgement, judge};
use saw_model::judgement::Source;

fn judged(read_errors: &[&str], merges_left_unchecked: &[&str]) -> Judgement {
    let evidence = Evidence {
        target: "t".to_string(),
        source: Source::Local,
        by_matcher: HashMap::new(),
        matcher_order: Vec::new(),
        read_errors: read_errors.iter().map(|line| line.to_string()).collect(),
        coverage_notes: Vec::new(),
        merges_left_unchecked: merges_left_unchecked.iter().map(|line| line.to_string()).collect(),
        checkout: None,
        out_of_time: false,
        narrowed_to: Vec::new(),
        changes_since: None,
    };
    judge(evidence, &[], &[])
}

#[test]
fn nothing_more_unread_leaves_the_judgement_as_it_was() {
    for (read_errors, merges) in [(&[][..], &[][..]), (&["a"][..], &["merge m"][..])] {
        let mut later = judged(read_errors, merges);
        later.add_unread(Vec::new());
        later.add_unread(read_errors.iter().map(|line| line.to_string()));
        assert_eq!(later, judged(read_errors, merges));
    }
}

#[test]
fn more_unread_reads_as_if_the_judge_had_been_given_it() {
    let mut later = judged(&["b"], &["merge m"]);
    later.add_unread(["a".to_string(), "a".to_string()]);
    assert_eq!(later.error(), judged(&["b", "a"], &["merge m"]).error());
    let mut first = judged(&[], &["merge m"]);
    first.add_unread(["a".to_string()]);
    assert_eq!(first.error(), judged(&["a"], &["merge m"]).error());
    assert_eq!(first.error(), Some("1 path(s) unreadable: a; merge m".to_string()));
}

#[test]
fn the_sentence_naming_a_stored_payload_is_kept_and_shown() {
    let mut later = judged(&[], &[]);
    assert_eq!(later.stored_payload(), None);
    later.keep_stored_payload("1 file(s) are still stored with the payload".to_string());
    assert_eq!(later.stored_payload(), Some("1 file(s) are still stored with the payload"));
    assert_eq!(saw_model::documents::scan::TargetResult::from(&later).stored_payload.as_deref(), Some("1 file(s) are still stored with the payload"));
}
