//! Answers requests read one per line in JSON: judges the evidence a request names, with its
//! allowlist and signatures, and writes the result main prints for that target.

use std::collections::HashMap;
use std::io::{self, BufRead, Write};

use serde_json::Value as Json;

use saw_detect::signatures::Signature;
use saw_engine::judge::{CheckoutEvidence, Evidence, KeptCopy, RepositoryEvidence, judge};
use saw_model::documents::scan::TargetResult;
use saw_model::finding::Finding;
use saw_model::judgement::Source;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

fn texts(value: &Json) -> Vec<String> {
    value.as_array().into_iter().flatten().filter_map(|item| item.as_str().map(str::to_string)).collect()
}

fn finding(value: &Json) -> Finding {
    serde_json::from_value(value.clone()).expect("a finding as main writes it")
}

fn checkout(value: &Json) -> Option<CheckoutEvidence> {
    let found = value.as_object()?;
    let repository = found.get("repository").and_then(Json::as_object).map(|repository| RepositoryEvidence {
        kept_copies: repository.get("kept_copies").and_then(Json::as_array).map(|copies| {
            copies
                .iter()
                .map(|copy| KeptCopy { path: copy["path"].as_str().unwrap_or_default().into(), fix_committed: copy["fix_committed"].as_bool().unwrap_or(false) })
                .collect()
        }),
        history_note: repository.get("history_note").and_then(Json::as_str).map(str::to_string),
    });
    Some(CheckoutEvidence { residue: found.get("residue").filter(|residue| !residue.is_null()).map(finding), repository })
}

fn evidence(request: &Json) -> Evidence {
    let found = &request["evidence"];
    let by_matcher: HashMap<String, Vec<Finding>> = found["by_matcher"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, findings)| (name.clone(), findings.as_array().into_iter().flatten().map(finding).collect()))
        .collect();
    Evidence {
        target: found["target"].as_str().unwrap_or_default().to_string(),
        source: if found["source"] == "remote" { Source::Remote } else { Source::Local },
        by_matcher,
        matcher_order: texts(&found["matcher_order"]),
        read_errors: texts(&found["read_errors"]),
        coverage_notes: texts(&found["coverage_notes"]),
        merges_left_unchecked: texts(&found["merges_left_unchecked"]),
        checkout: checkout(&found["checkout"]),
        out_of_time: false,
        narrowed_to: Vec::new(),
        changes_since: None,
    }
}

fn items(value: Option<Value>) -> Vec<Value> {
    value.and_then(|list| list.as_list().map(|items| items.iter().collect())).unwrap_or_default()
}

fn main() {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line.expect("a request line");
        let request: Json = serde_json::from_str(&line).expect("a JSON request");
        let read = loads(&line).expect("a JSON request");
        let allowlist = items(read.get("allowlist"));
        let signatures: Vec<Signature> = items(read.get("signatures")).into_iter().map(Signature::new).collect();
        let every: Vec<&Signature> = signatures.iter().collect();
        let judged = judge(evidence(&request), &allowlist, &every);
        let written = serde_json::to_string(&TargetResult::from(&judged)).expect("a result");
        writeln!(out, "{written}").expect("an answer written");
    }
}
