//! Print, for each JSON request on standard input naming an `op`, a `repo`, `empty_hooks` and
//! `neutral`, what the git layer of `saw fix amend` answers to it.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};
use std::path::Path;

use saw_git::remote::{GithubCloner, Transport, fetch_refs, force_update_head, publish_head, remote_head, remote_tags_at, what_the_remote_said};
use saw_git::write::amend::rewrite_commit;
use saw_git::write::capture::capture_bundle;
use saw_git::write::commit_signing::RewriteSigning;
use saw_git::write::rebuild::{RebuildInputs, commits_to_rebuild, ordered_graph, rebuild_without_payload};
use saw_git::write::replacement::replacement_tree;
use saw_git::{Folders, Git};
use saw_platform::env::Environment;
use saw_platform::sandbox::Sandbox;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;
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

fn answered(git: &Git, scratch: &Scratch, request: &Value) -> Value {
    let repo = Path::new(request["repo"].as_str().unwrap_or_default());
    let cloner = GithubCloner::new(git, None).over(&[Transport::Ssh]);
    let (slug, branch) = (text(request, "slug"), text(request, "branch"));
    let pushed = |done: Result<(), String>| json!({"ok": done.is_ok(), "stderr": done.err().unwrap_or_default()});
    match text(request, "op").as_str() {
        "ordered_graph" => json!(ordered_graph(git, repo, &strings(&request["tips"]))),
        "rebuild" => rebuilt(git, scratch, repo, request),
        "capture_bundle" => {
            let orphaned: Vec<(String, String)> = request["orphaned"].as_array().into_iter().flatten().map(|pair| (pair[0].as_str().unwrap_or_default().into(), pair[1].as_str().unwrap_or_default().into())).collect();
            let found = capture_bundle(git, scratch, repo, &orphaned, Path::new(&text(request, "destination")));
            json!({"path": found.path.map(|path| path.to_string_lossy().into_owned()), "verified": found.verified, "commits": found.commits, "objects": found.objects, "reason": found.reason, "ok": found.reason.is_empty()})
        }
        "fetch_refs" => {
            let done = fetch_refs(git, scratch, &cloner, repo, None);
            json!({"ok": done.is_ok(), "reason": done.err().unwrap_or_default()})
        }
        "force_update_head" => pushed(force_update_head(git, scratch, &cloner, repo, &slug, &branch, &text(request, "lease"))),
        "publish_head" => pushed(publish_head(git, scratch, &cloner, repo, &slug, &branch, request["dest"].as_str())),
        "remote_head" => match remote_head(&cloner, &slug, &branch) {
            None => json!({"known": false, "sha": null}),
            Some(found) => json!({"known": true, "sha": found}),
        },
        "remote_tags_at" => match remote_tags_at(&cloner, &slug, &strings(&request["commits"])) {
            None => json!({"tags": [], "known": false}),
            Some(tags) => json!({"tags": tags, "known": true}),
        },
        "what_the_remote_said" => json!(what_the_remote_said(&text(request, "output"))),
        other => json!({"error": format!("no such op {other}")}),
    }
}

/// Rebuild the graph the tips reach from its infected commits, each replaced at its flagged paths.
fn rebuilt(git: &Git, scratch: &Scratch, repo: &Path, request: &Value) -> Value {
    let flagged: BTreeMap<String, Vec<SurrogateText>> = request["flagged"].as_object().into_iter().flatten().map(|(commit, paths)| (commit.clone(), strings(paths).into_iter().map(SurrogateText::from).collect())).collect();
    let infected: BTreeSet<String> = flagged.keys().cloned().collect();
    let Some(graph) = ordered_graph(git, repo, &strings(&request["tips"])) else { return json!({"error": "no graph"}) };
    let plan = commits_to_rebuild(&graph, &infected);
    let mut inputs = RebuildInputs::default();
    for (commit, paths) in &flagged {
        inputs.replacements.insert(commit.clone(), replacement_tree(git, scratch, repo, commit, paths, None));
    }
    inputs.proven = request["proven"].as_object().into_iter().flatten().map(|(path, blobs)| (SurrogateText::from(path.as_str()), strings(blobs).into_iter().collect())).collect();
    inputs.steps.remove = request["remove"].as_object().into_iter().flatten().map(|(path, blob)| (SurrogateText::from(path.as_str()), blob.as_str().unwrap_or_default().to_string())).collect();
    inputs.steps.purge = strings(&request["purge"]).into_iter().map(SurrogateText::from).collect();
    let carrying: BTreeSet<SurrogateText> = strings(&request["carrying"]).into_iter().map(SurrogateText::from).collect();
    let judge = |_: &str, path: &SurrogateText| carrying.contains(path);
    inputs.still_carries = Some(&judge);
    let signing = RewriteSigning { signs: false, settings: Vec::new() };
    let mut write_commit = |commit: &str, tree: &str, parents: &[String]| rewrite_commit(git, scratch, repo, commit, tree, parents, &signing, Some(("Operator", "operator@example.test"))).map(|written| written.commit);
    let rebuild = rebuild_without_payload(git, scratch, repo, &plan, &inputs, &mut write_commit);
    let blocked: BTreeMap<&String, [&String; 2]> = rebuild.blocked.iter().map(|(commit, (kind, reason))| (commit, [kind, reason])).collect();
    json!({"plan": plan, "mapping": rebuild.mapping, "blocked": blocked, "replaced": rebuild.replaced, "carried": rebuild.carried})
}

fn text(request: &Value, key: &str) -> String {
    request[key].as_str().unwrap_or_default().to_string()
}

fn strings(listed: &Value) -> Vec<String> {
    listed.as_array().into_iter().flatten().map(|value| value.as_str().unwrap_or_default().to_string()).collect()
}
