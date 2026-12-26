//! Print what the local rewrite of `saw fix amend` comes to for each JSON request on standard input.
//! A version carrying the request's `mark` is confirmed, and the operator answers each arrival with `delivery`.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use saw_act::amend::history::{CommittedFiles, Placing, VersionScan, VersionsScanned};
use saw_act::amend::rewrite::{Found, RewriteGithub, RewriteRun, Rewritten, rewrite_history};
use saw_act::fix::FolderScan;
use saw_act::remediation::changes::GitignoreMarkers;
use saw_act::remediation::oracle::ContentJudge;
use saw_git::history::GitRepo;
use saw_git::pushed::Introduced;
use saw_git::{Folders, Git};
use saw_model::finding::Finding;
use saw_model::fix_report::amend_outcome::{AmendOutcome, Reason};
use saw_model::fix_report::questions::{Answer, DeliveryAnswer, Question, Resolution, Resolver};
use saw_platform::env::Environment;
use saw_platform::sandbox::scratch::Scratch;
use serde_json::{Value, json};

struct MarkJudge(String);

impl ContentJudge for MarkJudge {
    fn confirms(&self, content: &[u8], _path: &str, _is_symlink: bool) -> Option<String> {
        String::from_utf8_lossy(content).contains(&self.0).then(|| "payload".to_string())
    }
}

struct MarkScan<'a> {
    objects: &'a GitRepo<'a>,
    mark: String,
}

impl VersionScan for MarkScan<'_> {
    fn scan(&self, _repo: &Path, _display: &str, versions: &[Introduced]) -> VersionsScanned {
        let mut scanned = VersionsScanned::default();
        for (at, version) in versions.iter().enumerate() {
            let path = version.path.with_surrogates_replaced();
            match self.objects.blob_bytes(&version.oid) {
                None => {
                    scanned.unread.insert(path);
                }
                Some(bytes) if String::from_utf8_lossy(&bytes).contains(&self.mark) => scanned.findings.push((finding(&path), Some(at))),
                Some(_) => {}
            }
        }
        scanned
    }
}

struct NoCommittedScan;

impl CommittedFiles for NoCommittedScan {
    fn scan_commit(&self, _repo: &Path, _commit: &str) -> Option<FolderScan> {
        None
    }

    fn scan_checkout(&self, _repo: &Path, _commit: &str, _files: Vec<PathBuf>) -> Option<FolderScan> {
        None
    }
}

/// Answers each question from the request and notes what was asked.
struct Operator {
    delivery: Option<String>,
    asked: Vec<Value>,
}

impl Resolver for Operator {
    fn resolve(&mut self, question: &Question) -> Answer {
        match question {
            Question::Delivery(asked) => {
                let files: Vec<String> = asked.files.iter().map(|file| file.path.with_surrogates_replaced()).collect();
                self.asked.push(json!(["delivery", asked.commit, files]));
                let action = self.delivery.clone().unwrap_or_default();
                Answer::Delivery(DeliveryAnswer { chosen: if action == "take-out" { asked.files.iter().map(|file| file.path.clone()).collect() } else { Vec::new() }, action })
            }
            Question::Finding(item) => {
                self.asked.push(json!(["finding", item.path, item.commit]));
                Answer::Finding(Resolution { action: "keep".into(), ..Resolution::default() })
            }
            _ => Answer::Finding(Resolution::default()),
        }
    }
}

fn finding(path: &str) -> Finding {
    serde_json::from_value(json!({"signature_id": "payload", "category": "worm", "severity": "critical", "path": path,
        "description": "payload", "remediation": "remove-file", "confidence": "confirmed", "related_paths": [], "payload_paths": [],
        "refs": [], "composed_evidence": false, "advisory_only": false, "line": null, "evidence": null, "vector": null,
        "commit_sha": null, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null,
        "package_name": null, "reference": null, "also_reads": []}))
    .expect("a finding")
}

fn text(request: &Value, key: &str) -> String {
    request[key].as_str().unwrap_or_default().to_string()
}

fn reasons(reasons: &[Reason]) -> Value {
    json!(reasons.iter().map(|reason| json!([reason.cause.name(), reason.detail, reason.subjects])).collect::<Vec<_>>())
}

fn outcome(outcome: &AmendOutcome) -> Value {
    json!({"completed": outcome.completed, "commit": outcome.commit, "reasons": reasons(&outcome.reasons), "recovery": !outcome.recovery.is_empty()})
}

fn main() -> Result<(), String> {
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let folders = Folders { empty_hooks: text(&request, "empty_hooks").into(), neutral: text(&request, "neutral").into() };
        for folder in [&folders.empty_hooks, &folders.neutral, &PathBuf::from(text(&request, "scratch"))] {
            std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
        }
        let environment = Environment::from_process();
        let git = Git::new(folders, environment.os_variables().clone());
        let answer = answered(&git, &environment, &request);
        writeln!(io::stdout(), "{answer}").map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn answered(git: &Git, environment: &Environment, request: &Value) -> Value {
    let repo = PathBuf::from(text(request, "repo"));
    let scratch_dir = PathBuf::from(text(request, "scratch"));
    let scratch = Scratch::new(scratch_dir.clone(), scratch_dir.join("kept"));
    let objects = GitRepo::new(&repo, git, None);
    let mark = text(request, "mark");
    let (markers, judge) = (GitignoreMarkers::new(&[]).expect("the markers"), MarkJudge(mark.clone()));
    let placing = Placing { signatures: &[], gitignore_markers: &markers, judge: &judge };
    let versions = MarkScan { objects: &objects, mark };
    let heads: BTreeMap<String, Value> = request["remote_heads"].as_object().into_iter().flatten().map(|(name, head)| (name.clone(), head.clone())).collect();
    let remote_head = |name: &str| heads.get(name).map(|head| head.as_str().map(String::from));
    let github = RewriteGithub { signing_keys: &Vec::new, account: &|| None, remote_head: &remote_head };
    let run = RewriteRun {
        git,
        scratch: &scratch,
        repo: &repo,
        display: "repo",
        slug: "your-org/your-repo",
        token: Some("fake-token-for-tests"),
        environment,
        placing: &placing,
        versions: &versions,
        committed: &NoCommittedScan,
        github: &github,
        operator_context: None,
        keep_operator_changes: false,
    };
    let found = |entry: &Value| match entry {
        Value::Array(pair) => Finding { commit_sha: pair[1].as_str().map(String::from), ..finding(pair[0].as_str().unwrap_or_default()) },
        other => finding(other.as_str().unwrap_or_default()),
    };
    let scan = FolderScan { findings: request["findings"].as_array().into_iter().flatten().map(found).collect(), ..FolderScan::default() };
    let operator = RefCell::new(Operator { delivery: request["delivery"].as_str().map(String::from), asked: Vec::new() });
    let asking = request["ask"].as_bool().unwrap_or(true).then_some(&operator as &RefCell<dyn Resolver>);
    let mut found = Found::default();
    let rewritten = rewrite_history(&run, &scan, asking, &mut found);
    let asked = operator.borrow().asked.clone();
    match rewritten {
        Rewritten::Refused(refusal) => json!({"refused": outcome(&refusal), "asked": asked}),
        Rewritten::Ready(ready) => json!({
            "ready": {"label": ready.label, "removed": ready.removed, "moved": ready.moved.keys().collect::<Vec<_>>(),
                      "isolated": ready.isolated.iter().map(|branch| json!([branch.name, branch.reason.as_ref().map(|reason| reason.cause.name())])).collect::<Vec<_>>(),
                      "leading": reasons(&ready.leading_reasons), "added": reasons(&ready.added_reasons), "captured": ready.captured.is_some()},
            "asked": asked,
        }),
    }
}
