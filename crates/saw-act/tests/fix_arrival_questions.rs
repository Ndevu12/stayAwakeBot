//! The answers about files added beside a payload settle as main settles them: a take-out takes the chosen files and
//! keeps the rest, a keep keeps every file, no answer leaves the delivery undecided, and only the first ten are asked.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use saw_act::fix::arrival_questions::{ASKED_PER_RUN, decisions, settle};
use saw_model::fix_report::questions::{Answer, ArrivedFile, DeliveryAnswer, DeliveryQuestion, KEEP, Question, Resolver, TAKE_OUT, UNANSWERED};
use saw_utils::encodings::surrogate_text::SurrogateText;

/// Answers each delivery with the next answer given, counting the questions put.
struct Scripted {
    answers: Vec<DeliveryAnswer>,
    asked: usize,
}

impl Resolver for Scripted {
    fn resolve(&mut self, _question: &Question) -> Answer {
        self.asked += 1;
        Answer::Delivery(if self.answers.is_empty() { DeliveryAnswer::default() } else { self.answers.remove(0) })
    }
}

fn answer(action: &str, chosen: &[&str]) -> DeliveryAnswer {
    DeliveryAnswer { action: action.to_string(), chosen: chosen.iter().map(|path| SurrogateText::from(*path)).collect() }
}

fn delivery(commit: &str, files: &[(&str, &str)]) -> DeliveryQuestion {
    let files = files.iter().map(|(path, blob)| ArrivedFile { path: SurrogateText::from(*path), blob: blob.to_string() }).collect();
    DeliveryQuestion { commit: commit.to_string(), files, ..DeliveryQuestion::default() }
}

fn paths(files: &[ArrivedFile]) -> Vec<String> {
    files.iter().map(|file| file.path.with_surrogates_replaced()).collect()
}

#[test]
fn a_take_out_takes_the_chosen_files_and_keeps_the_rest() {
    let scripted = RefCell::new(Scripted { answers: vec![answer(TAKE_OUT, &["a.js"])], asked: 0 });
    let settled = settle(&[delivery("c1", &[("a.js", "b1"), ("b.js", "b2")])], &scripted, &BTreeMap::new());
    assert_eq!(paths(&settled.take_out), ["a.js"]);
    assert_eq!(paths(&settled.kept), ["b.js"]);
    assert!(settled.undecided.is_empty());
    let made: Vec<(String, String)> = decisions(&settled).into_iter().map(|decision| (decision.path.with_surrogates_replaced(), decision.decision)).collect();
    assert_eq!(made, [("b.js".to_string(), "keep".to_string()), ("a.js".to_string(), "take-out".to_string())]);
}

#[test]
fn a_keep_keeps_every_file_and_no_answer_leaves_the_delivery_undecided() {
    let scripted = RefCell::new(Scripted { answers: vec![answer(KEEP, &[]), answer(UNANSWERED, &[])], asked: 0 });
    let settled = settle(&[delivery("c1", &[("a.js", "b1")]), delivery("c2", &[("b.js", "b2")])], &scripted, &BTreeMap::new());
    assert_eq!(paths(&settled.kept), ["a.js"]);
    assert!(settled.take_out.is_empty());
    assert_eq!(settled.undecided.iter().map(|question| question.commit.as_str()).collect::<Vec<_>>(), ["c2"]);
}

#[test]
fn a_path_chosen_again_at_another_blob_is_left_undecided() {
    let scripted = RefCell::new(Scripted { answers: vec![answer(TAKE_OUT, &["a.js"]), answer(TAKE_OUT, &["a.js"])], asked: 0 });
    let settled = settle(&[delivery("c1", &[("a.js", "b1")]), delivery("c2", &[("a.js", "b2")])], &scripted, &BTreeMap::new());
    assert_eq!(paths(&settled.take_out), ["a.js"]);
    assert_eq!(settled.undecided.len(), 1);
    assert_eq!(paths(&settled.undecided[0].files), ["a.js"]);
}

#[test]
fn only_the_first_ten_deliveries_are_asked() {
    let questions: Vec<DeliveryQuestion> = (0..ASKED_PER_RUN + 2).map(|at| delivery(&format!("c{at}"), &[("a.js", "b1")])).collect();
    let scripted = RefCell::new(Scripted { answers: vec![answer(KEEP, &[]); ASKED_PER_RUN + 2], asked: 0 });
    let settled = settle(&questions, &scripted, &BTreeMap::new());
    assert_eq!(scripted.borrow().asked, ASKED_PER_RUN);
    assert_eq!(settled.undecided.len(), 2);
}

#[test]
fn a_taken_file_is_delivered_in_every_commit_that_added_it() {
    let scripted = RefCell::new(Scripted { answers: vec![answer(TAKE_OUT, &["a.js"])], asked: 0 });
    let added_by = BTreeMap::from([((SurrogateText::from("a.js"), "b1".to_string()), BTreeSet::from(["c0".to_string(), "c1".to_string()]))]);
    let settled = settle(&[delivery("c1", &[("a.js", "b1")])], &scripted, &added_by);
    assert_eq!(decisions(&settled)[0].forms, ["c1", "c0"]);
}
