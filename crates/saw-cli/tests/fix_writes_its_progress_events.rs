//! `saw fix --progress=jsonl` writes its progress events alone on the error stream, and why it stops.

#![cfg(unix)]

mod support;

use std::ffi::OsStr;

use saw_platform::sandbox::Isolated;
use serde_json::Value as Json;
use support::payload_repository::{repository_named, saw};

/// Give each event a run wrote, its target or step named, and each line that is no event.
fn said(stderr: &str) -> (Vec<String>, Vec<&str>) {
    let (mut events, mut others) = (Vec::new(), Vec::new());
    for line in stderr.lines() {
        let Ok(event) = serde_json::from_str::<Json>(line) else {
            others.push(line);
            continue;
        };
        let shown = |name: &str| event[name].as_str().map(|text| text.rsplit('/').next().unwrap_or(text).to_string());
        let counted = ["steps", "index", "of", "exit"].into_iter().filter_map(|name| event[name].as_u64()).map(|count| count.to_string());
        let words = event["label"].as_str().and_then(|label| label.split(' ').next()).map(str::to_string);
        events.push(shown("event").into_iter().chain(words).chain(shown("path")).chain(shown("label")).chain(counted).collect::<Vec<_>>().join(" "));
    }
    (events, others)
}

#[test]
fn a_fix_of_one_repository_writes_each_step_and_nothing_for_a_person() {
    let sandbox = Isolated::new("fix-events-one").unwrap();
    let repository = repository_named(&sandbox, OsStr::new("one"));
    for more in [&[][..], &["--json"], &["--stream"], &["--ask=jsonl"]] {
        let done = saw(&sandbox, &repository, &[&["fix", ".", "--progress=jsonl"], more].concat(), None);
        let stderr = done.said();
        let (events, others) = said(&stderr);
        assert_eq!(events, ["start 1", "target one 1 1", "step scanning one", "step fixing one", "done 0"], "{more:?} {stderr}");
        assert!(others.is_empty(), "{more:?} {others:?}");
        assert_eq!(serde_json::from_slice::<Json>(&done.stdout).is_ok(), more == ["--json"]);
    }
}

#[test]
fn a_fix_of_several_repositories_names_each_with_its_place_on_any_number_of_workers() {
    let sandbox = Isolated::new("fix-events-two").unwrap();
    let one = repository_named(&sandbox, OsStr::new("one"));
    repository_named(&sandbox, OsStr::new("two"));
    let root = one.parent().unwrap();
    let alone = saw(&sandbox, root, &["fix", "one", "two", "-j1", "--progress=jsonl"], None).said();
    assert_eq!(said(&alone), (["start 2", "target one 1 2", "step scanning scanning 2 targets", "step fixing one", "target two 2 2", "step fixing two", "done 0"].map(String::from).to_vec(), Vec::new()));
    let shared = saw(&sandbox, root, &["fix", "one", "two", "-j2", "--progress=jsonl"], None).said();
    let (mut events, others) = said(&shared);
    assert!(events.len() == 5 && others.is_empty(), "{shared}");
    events[2..4].sort();
    assert_eq!(events, ["start 2", "step scanning scanning 2 targets", "target one 1 2", "target two 2 2", "done 0"]);
}

#[test]
fn a_fix_that_stops_says_why_and_still_ends_its_events() {
    let sandbox = Isolated::new("fix-events-stopped").unwrap();
    let repository = repository_named(&sandbox, OsStr::new("one"));
    sandbox.folder("empty").unwrap();
    for (args, why) in [(&["../missing"][..], "no such path"), (&[".", "--branch", "nope"], "no branch 'nope'"), (&["../empty"], "No git repository"), (&[".", "--pr"], "signed in to GitHub")] {
        let done = saw(&sandbox, &repository, &[&["fix"], args, &["--progress=jsonl"]].concat(), None);
        let stderr = done.said();
        let (events, others) = said(&stderr);
        assert_eq!(events, ["start".to_string(), format!("done {}", done.code.unwrap())], "{args:?} {stderr}");
        assert!(others.iter().any(|line| line.contains(why)), "{args:?} {others:?}");
    }
    let amend = saw(&sandbox, &repository, &["fix", "amend", "--progress=jsonl"], None);
    assert_eq!(amend.said(), "saw fix amend does not take --progress\n");
}
