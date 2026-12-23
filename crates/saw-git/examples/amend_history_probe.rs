//! Print, for each JSON request on standard input naming an `op`, a `repo`, `empty_hooks` and
//! `neutral`, what the amend history core answers.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};
use std::path::Path;

use saw_git::history::reads::Entry;
use saw_git::working_tree::prepared_move::{HeldBefore, StagedEntries};
use saw_git::write::amend::{BranchHead, KeptWork, Refused, checkout_holding, discarded_delta, point_branch_at, point_branches, replacement_commit, restore_branches, rewrite_commit};
use saw_git::write::replacement::{Replacement, StillCarries, replacement_tree};
use saw_git::write::signing_decision::signing_status;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_git::write::commit_signing::RewriteSigning;
use saw_git::{Folders, Git};
use saw_platform::env::Environment;
use saw_platform::sandbox::Sandbox;
use serde_json::{Value, json};

fn main() -> Result<(), String> {
    let environment = Environment::from_process();
    let inherited = environment.os_variables().clone();
    let sandbox = Sandbox::new(environment);
    let mut out = io::stdout();
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let folders = Folders { empty_hooks: text(&request, "empty_hooks").into(), neutral: text(&request, "neutral").into() };
        for folder in [&folders.empty_hooks, &folders.neutral] {
            std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
        }
        let git = Git::new(folders, inherited.clone());
        let answer = answered(&git, sandbox.scratch(), &request);
        writeln!(out, "{answer}").map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn answered(git: &Git, scratch: &saw_platform::sandbox::scratch::Scratch, request: &Value) -> Value {
    let repo = Path::new(request["repo"].as_str().unwrap_or_default());
    match text(request, "op").as_str() {
        "rewrite_commit" => {
            let signing = RewriteSigning { signs: request["signs"].as_bool().unwrap_or(false), settings: pairs(&request["settings"]) };
            let committer = request["committer"].as_array().map(|named| (named[0].as_str().unwrap_or_default(), named[1].as_str().unwrap_or_default()));
            match rewrite_commit(git, scratch, repo, &text(request, "commit"), &text(request, "tree"), &strings(&request["parents"]), &signing, committer) {
                Ok(written) => json!({"commit": written.commit, "kind": "", "refusal": ""}),
                Err(refused) => json!({"commit": "", "kind": refused.kind, "refusal": refused.reason}),
            }
        }
        "discarded_delta" => json!(discarded_delta(git, repo, &text(request, "merge"), &text(request, "tree")).map(|paths| paths.iter().map(|path| String::from_utf8_lossy(path).into_owned()).collect::<Vec<_>>())),
        "checkout_holding" => match checkout_holding(git, repo, &text(request, "branch")) {
            Ok(holder) => json!({"worktree": holder.map(|path| path.to_string_lossy().into_owned())}),
            Err(_) => json!({"error": true}),
        },
        "point_branch_at" => {
            let restore = request["restage"].as_object().map(|_| HeldBefore { staged: staged(&request["restage"]), ..HeldBefore::default() });
            let (keep, mut before) = (request["keep"].as_array().map(|_| paths(&request["keep"])), HeldBefore::default());
            let kept = KeptWork { keep: keep.as_ref(), record: Some(&mut before), restore: restore.as_ref() };
            let moved = unwound(point_branch_at(git, scratch, repo, &text(request, "branch"), &text(request, "new"), &text(request, "old"), kept).map(|moved| json!(moved)));
            if request["record_staging"].as_bool() == Some(true) { json!({"moved": moved, "staging": staged_json(&before.staged)}) } else { moved }
        }
        "point_branches" => {
            let keep: BTreeMap<String, BTreeSet<Vec<u8>>> = request["keep"].as_object().into_iter().flatten().map(|(name, listed)| (name.clone(), paths(listed))).collect();
            let mut staging = BTreeMap::new();
            let moved = unwound(point_branches(git, scratch, repo, &heads(&request["heads"]), &map(&request["new_tips"]), &keep, Some(&mut staging)).map(|moved| json!(moved)));
            if request["record_staging"].as_bool() == Some(true) { json!({"moved": moved, "staging": staging.iter().map(|(name, kept)| (name.clone(), staged_json(&kept.staged))).collect::<BTreeMap<_, _>>()}) } else { moved }
        }
        "restore_branches" => json!(restore_branches(git, scratch, repo, &heads(&request["heads"]), &map(&request["moved"]), &strings(&request["failed"]), &BTreeMap::new(), None)),
        "replacement_tree" | "replacement_commit" => {
            let flagged: Vec<SurrogateText> = strings(&request["flagged"]).into_iter().map(SurrogateText::from).collect();
            let carrying: Option<Vec<String>> = request["carrying"].as_array().map(|_| strings(&request["carrying"]));
            let judge = |_: &str, path: &SurrogateText| carrying.as_ref().is_some_and(|carrying| carrying.iter().any(|named| SurrogateText::from(named) == *path));
            let still_carries: Option<StillCarries> = carrying.as_ref().map(|_| &judge as StillCarries);
            let commit = text(request, "commit");
            if text(request, "op") == "replacement_tree" {
                replaced(replacement_tree(git, scratch, repo, &commit, &flagged, still_carries))
            } else {
                let signing = RewriteSigning { signs: request["signs"].as_bool().unwrap_or(false), settings: pairs(&request["settings"]) };
                let committer = request["committer"].as_array().map(|named| (named[0].as_str().unwrap_or_default(), named[1].as_str().unwrap_or_default()));
                replaced(replacement_commit(git, scratch, repo, &commit, &flagged, &signing, still_carries, committer))
            }
        }
        "signing_status" => {
            let registered = strings(&request["registered"]);
            let reader = || registered.clone();
            let keys: Option<&dyn Fn() -> Vec<String>> = request["registered"].as_array().map(|_| &reader as &dyn Fn() -> Vec<String>);
            let status = signing_status(git, scratch, repo, request["history_is_signed"].as_bool().unwrap_or(false), keys);
            json!({"required": status.required, "available": status.available, "reason": status.reason, "signature_format": status.signature_format, "args": status.rewrite_signing().settings_given()})
        }
        other => json!({"error": format!("no such op {other}")}),
    }
}

fn unwound(answer: Result<Value, saw_git::write::amend::UnwindFailed>) -> Value {
    answer.unwrap_or_else(|failed| json!({"unwind_failed": {"unrestored": failed.unrestored, "moved": failed.moved}}))
}

fn replaced(answer: Result<Replacement, Refused>) -> Value {
    match answer {
        Ok(found) => {
            let shown = |listed: &[SurrogateText]| listed.iter().map(|path| path.as_replaced_str().into_owned()).collect::<Vec<_>>();
            let plan: Vec<Value> = found.plan.iter().map(|(path, entry)| json!([path.as_replaced_str(), entry.as_ref().map(|Entry { mode, oid }| json!([mode, oid]))])).collect();
            json!({"tree": found.tree, "commit": found.commit, "plan": plan, "reverted": shown(&found.reverted), "removed": shown(&found.removed), "recovered": shown(&found.recovered), "kind": "", "refusal": ""})
        }
        Err(refused) => json!({"tree": "", "commit": "", "plan": [], "reverted": [], "removed": [], "recovered": [], "kind": refused.kind, "refusal": refused.reason}),
    }
}

fn paths(listed: &Value) -> BTreeSet<Vec<u8>> {
    strings(listed).into_iter().map(String::into_bytes).collect()
}

fn staged(given: &Value) -> StagedEntries {
    let entry = |value: &Value| value.as_array().map(|pair| (text_at(pair, 0).into_bytes(), text_at(pair, 1).into_bytes()));
    given.as_object().into_iter().flatten().map(|(path, value)| (path.clone().into_bytes(), entry(value))).collect()
}

fn staged_json(kept: &StagedEntries) -> Value {
    let lossy = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    json!(kept.iter().map(|(path, entry)| (lossy(path), entry.as_ref().map(|(mode, oid)| json!([lossy(mode), lossy(oid)])))).collect::<BTreeMap<_, _>>())
}

fn text_at(pair: &[Value], at: usize) -> String {
    pair.get(at).and_then(Value::as_str).unwrap_or_default().to_string()
}

fn text(request: &Value, key: &str) -> String {
    request[key].as_str().unwrap_or_default().to_string()
}

fn strings(listed: &Value) -> Vec<String> {
    listed.as_array().into_iter().flatten().map(|value| value.as_str().unwrap_or_default().to_string()).collect()
}

fn pairs(listed: &Value) -> Vec<(String, String)> {
    listed.as_array().into_iter().flatten().map(|pair| (pair[0].as_str().unwrap_or_default().to_string(), pair[1].as_str().unwrap_or_default().to_string())).collect()
}

fn map(given: &Value) -> BTreeMap<String, String> {
    given.as_object().into_iter().flatten().map(|(key, value)| (key.clone(), value.as_str().unwrap_or_default().to_string())).collect()
}

fn heads(listed: &Value) -> Vec<BranchHead> {
    listed.as_array().into_iter().flatten().map(|head| BranchHead { name: text(head, "name"), replayed_tip: text(head, "tip"), expected: text(head, "old") }).collect()
}
