//! Print what `saw fix amend` comes to end to end for each JSON request on standard input, GitHub answering
//! from a loopback script and the origin served by the request's git settings. A version carrying `mark` is confirmed.

use std::cell::RefCell;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use saw_act::amend::history::{CommittedFiles, Placing, VersionScan, VersionsScanned};
use saw_act::amend::rewrite::Found;
use saw_act::amend::{AmendRepository, GithubReach, amend_history};
use saw_act::fix::FolderScan;
use saw_act::remediation::changes::GitignoreMarkers;
use saw_act::remediation::oracle::ContentJudge;
use saw_git::history::GitRepo;
use saw_git::pushed::Introduced;
use saw_git::remote::{GithubCloner, GithubToken};
use saw_git::{Folders, Git};
use saw_model::finding::Finding;
use saw_model::fix_report::amend_outcome::{AmendOutcome, Reason};
use saw_model::fix_report::questions::{Answer, DeliveryAnswer, Question, Resolution, Resolver};
use saw_platform::env::Environment;
use saw_platform::network::Request;
#[path = "../../saw-platform/tests/support/loopback_github.rs"]
mod loopback_github;

use loopback_github::LoopbackGithub;
use saw_platform::sandbox::scratch::Scratch;
use serde_json::{Value, json};

const SLUG: &str = "your-org/your-repo";
const TOKEN: &str = "fake-token-for-tests";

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

fn reason(reason: &Reason) -> Value {
    json!([reason.cause.name(), reason.detail, reason.subjects, reason.said])
}

fn outcome(outcome: &AmendOutcome) -> Value {
    json!({"completed": outcome.completed, "commit": outcome.commit, "removed": outcome.removed, "recovery": !outcome.recovery.is_empty(),
           "branches": outcome.branches.iter().map(|branch| json!([branch.name, branch.force_updated, branch.reason.as_ref().map(reason)])).collect::<Vec<_>>(),
           "reasons": outcome.reasons.iter().map(reason).collect::<Vec<_>>()})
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
        let answer = answered(&git, &environment, &request)?;
        writeln!(io::stdout(), "{answer}").map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn answered(git: &Git, environment: &Environment, request: &Value) -> Result<Value, String> {
    let scratch_dir = PathBuf::from(text(request, "scratch"));
    let scratch = Scratch::new(scratch_dir.clone(), scratch_dir.join("kept"));
    let answers: Vec<(u16, String)> = request["answers"].as_array().into_iter().flatten().map(|pair| (pair[0].as_u64().unwrap_or(404) as u16, pair[1].as_str().unwrap_or("{}").to_string())).collect();
    let stand_in = LoopbackGithub::start(answers).map_err(|e| e.to_string())?;
    let fetch = |sent: &Request| stand_in.fetch(sent);
    let github = GithubReach { fetch: &fetch, identity_fallback: None };
    let remote = request["remote"].as_bool().unwrap_or(false);
    let repo = if remote {
        let clone = scratch.new_dir("a clone", None).map_err(|e| e.to_string())?.join("repo");
        if !GithubCloner::new(git, Some(GithubToken::new(TOKEN.to_string()))).clone_whole_into(SLUG, &clone) {
            return Ok(json!({"cloned": false, "requests": requests(&stand_in)}));
        }
        clone
    } else {
        PathBuf::from(text(request, "repo"))
    };
    let objects = GitRepo::new(&repo, git, None);
    let mark = text(request, "mark");
    let (markers, judge) = (GitignoreMarkers::new(&[]).expect("the markers"), MarkJudge(mark.clone()));
    let placing = Placing { signatures: &[], gitignore_markers: &markers, judge: &judge };
    let versions = MarkScan { objects: &objects, mark };
    let display = if remote { SLUG } else { "repo" };
    let target = AmendRepository {
        git,
        scratch: &scratch,
        repo: &repo,
        display,
        token: Some(TOKEN),
        environment,
        github: &github,
        placing: &placing,
        versions: &versions,
        committed: &NoCommittedScan,
        operator_context: None,
        operator_checkout: false,
    };
    let found = |entry: &Value| match entry {
        Value::Array(pair) => Finding { commit_sha: pair[1].as_str().map(String::from), ..finding(pair[0].as_str().unwrap_or_default()) },
        other => finding(other.as_str().unwrap_or_default()),
    };
    let scan = || FolderScan { findings: request["findings"].as_array().into_iter().flatten().map(found).collect(), ..FolderScan::default() };
    let operator = RefCell::new(Operator { delivery: request["delivery"].as_str().map(String::from), asked: Vec::new() });
    let asking = request["ask"].as_bool().unwrap_or(true).then_some(&operator as &RefCell<dyn Resolver>);
    let amended = amend_history(&target, &scan, asking, &mut Found::default());
    let asked = operator.borrow().asked.clone();
    Ok(json!({"outcome": outcome(&amended), "asked": asked, "requests": requests(&stand_in), "repo": repo}))
}

fn requests(stand_in: &LoopbackGithub) -> Value {
    json!(stand_in.received().iter().map(|sent| json!([sent.method, sent.path])).collect::<Vec<_>>())
}

