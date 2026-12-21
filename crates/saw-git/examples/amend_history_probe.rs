//! Print, for each JSON request on standard input naming an `op`, a `repo`, `empty_hooks` and
//! `neutral`, what the amend history core answers.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::Path;

use saw_git::write::amend::{BranchHead, checkout_holding, discarded_delta, point_branch_at, point_branches, restore_branches, rewrite_commit};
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
                Ok(commit) => json!({"commit": commit, "kind": "", "refusal": ""}),
                Err(refused) => json!({"commit": "", "kind": refused.kind, "refusal": refused.reason}),
            }
        }
        "discarded_delta" => json!(discarded_delta(git, repo, &text(request, "merge"), &text(request, "tree")).map(|paths| paths.iter().map(|path| String::from_utf8_lossy(path).into_owned()).collect::<Vec<_>>())),
        "checkout_holding" => match checkout_holding(git, repo, &text(request, "branch")) {
            Ok(holder) => json!({"worktree": holder.map(|path| path.to_string_lossy().into_owned())}),
            Err(_) => json!({"error": true}),
        },
        "point_branch_at" => unwound(point_branch_at(git, scratch, repo, &text(request, "branch"), &text(request, "new"), &text(request, "old")).map(|moved| json!(moved))),
        "point_branches" => unwound(point_branches(git, scratch, repo, &heads(&request["heads"]), &map(&request["new_tips"])).map(|moved| json!(moved))),
        "restore_branches" => json!(restore_branches(git, scratch, repo, &heads(&request["heads"]), &map(&request["moved"]), &strings(&request["failed"]))),
        other => json!({"error": format!("no such op {other}")}),
    }
}

fn unwound(answer: Result<Value, saw_git::write::amend::UnwindFailed>) -> Value {
    answer.unwrap_or_else(|failed| json!({"unwind_failed": {"unrestored": failed.unrestored, "moved": failed.moved}}))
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
