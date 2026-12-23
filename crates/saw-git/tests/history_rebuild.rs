//! Tests for rebuilding history without a payload and capturing what the rebuild orphans.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use saw_git::remote::what_the_remote_said;
use saw_git::write::amend::rewrite_commit;
use saw_git::write::capture::capture_bundle;
use saw_git::write::commit_signing::RewriteSigning;
use saw_git::write::rebuild::{RebuildInputs, commits_to_rebuild, ordered_graph, rebuild_without_payload};
use saw_git::write::replacement::replacement_tree;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

mod support;

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn make(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[]).trim().to_string()
}

fn commit(git: &Git, repo: &Path, name: &str, files: &[(&str, &str)]) -> String {
    for (path, text) in files {
        fs::write(repo.join(path), text).unwrap();
    }
    make(git, repo, &["add", "-A"]);
    make(git, repo, &["commit", "-q", "-m", name]);
    make(git, repo, &["rev-parse", "HEAD"])
}

/// A history A, B (adds the payload), C on main, and D on a branch from B merged as M.
fn history(isolated: &Isolated, git: &Git) -> (PathBuf, Vec<String>) {
    let repo = isolated.folder("repo").unwrap();
    make(git, &repo, &["init", "-q", "-b", "main"]);
    make(git, &repo, &["config", "user.email", "t@example.invalid"]);
    make(git, &repo, &["config", "user.name", "t"]);
    let a = commit(git, &repo, "A", &[("a.txt", "one\n")]);
    let b = commit(git, &repo, "B", &[("payload.js", "evil\n")]);
    make(git, &repo, &["branch", "feature"]);
    let c = commit(git, &repo, "C", &[("c.txt", "sea\n")]);
    make(git, &repo, &["checkout", "-q", "feature"]);
    let d = commit(git, &repo, "D", &[("d.txt", "dee\n")]);
    make(git, &repo, &["checkout", "-q", "main"]);
    make(git, &repo, &["merge", "-q", "--no-ff", "-m", "M", "feature"]);
    let m = make(git, &repo, &["rev-parse", "HEAD"]);
    (repo, vec![a, b, c, d, m])
}

#[test]
fn the_graph_lists_parents_first_and_the_rebuild_starts_at_the_infected_commit() {
    let isolated = Isolated::new("rebuild-graph").unwrap();
    let git = git_in(&isolated);
    let (repo, ids) = history(&isolated, &git);
    let graph = ordered_graph(&git, &repo, &[ids[4].clone()]).unwrap();
    let mut seen = BTreeSet::new();
    for (commit, parents) in &graph {
        assert!(parents.iter().all(|parent| seen.contains(parent)), "{graph:?}");
        seen.insert(commit.clone());
    }
    let plan: Vec<String> = commits_to_rebuild(&graph, &BTreeSet::from([ids[1].clone()])).into_iter().map(|(commit, _)| commit).collect();
    assert_eq!(plan.len(), 4);
    assert!(!plan.contains(&ids[0]));
}

#[test]
fn a_merge_history_is_rebuilt_with_the_payload_gone_from_every_commit_after_it() {
    let isolated = Isolated::new("rebuild-merge").unwrap();
    let git = git_in(&isolated);
    let scratch = isolated.sandbox().scratch();
    let (repo, ids) = history(&isolated, &git);
    let graph = commits_to_rebuild(&ordered_graph(&git, &repo, &[ids[4].clone()]).unwrap(), &BTreeSet::from([ids[1].clone()]));
    let payload = vec![SurrogateText::from("payload.js")];
    let mut inputs = RebuildInputs::default();
    inputs.replacements.insert(ids[1].clone(), replacement_tree(&git, scratch, &repo, &ids[1], &payload, None));
    inputs.proven.insert(payload[0].clone(), BTreeSet::from([make(&git, &repo, &["rev-parse", &format!("{}:payload.js", ids[1])])]));
    let signing = RewriteSigning { signs: false, settings: Vec::new() };
    let mut write = |commit: &str, tree: &str, parents: &[String]| rewrite_commit(&git, scratch, &repo, commit, tree, parents, &signing, Some(("Operator", "operator@example.test"))).map(|written| written.commit);
    let rebuild = rebuild_without_payload(&git, scratch, &repo, &graph, &inputs, &mut write);
    assert!(rebuild.blocked.is_empty(), "{:?}", rebuild.blocked);
    assert_eq!(rebuild.replaced, vec![ids[1].clone()]);
    let tip = rebuild.tip(&ids[4]);
    assert_ne!(tip, ids[4]);
    assert_eq!(make(&git, &repo, &["ls-tree", "--name-only", &tip]), "a.txt\nc.txt\nd.txt");
}

#[test]
fn what_a_rewrite_orphans_is_bundled_and_read_back_and_nothing_orphaned_is_an_empty_capture() {
    let isolated = Isolated::new("capture-bundle").unwrap();
    let git = git_in(&isolated);
    let scratch = isolated.sandbox().scratch();
    let (repo, ids) = history(&isolated, &git);
    let destination = isolated.folder("kept").unwrap().join("capture.bundle");
    let captured = capture_bundle(&git, scratch, &repo, &[(ids[4].clone(), ids[2].clone())], &destination);
    assert!(captured.ok() && captured.verified, "{captured:?}");
    assert_eq!(captured.commits, 2);
    let empty = capture_bundle(&git, scratch, &repo, &[(ids[1].clone(), ids[2].clone())], &destination.with_extension("none"));
    assert!(empty.ok() && empty.path.is_none() && !empty.verified);
    assert!(!capture_bundle(&git, scratch, &repo, &[(ids[1].clone(), String::new())], &destination).ok());
}

#[test]
fn the_remote_s_refusal_is_read_with_addresses_and_tokens_hidden() {
    let said = what_the_remote_said("remote: error: GH006: Protected branch\nTo https://x:ghp_abc@github.com/o/n.git\n ! [remote rejected] main -> main (hook declined)\nerror: failed to push some refs\n");
    assert_eq!(said, "GH006: Protected branch; hook declined");
    assert_eq!(what_the_remote_said("token ghp_abc and https://host/x\nTo there\n"), "token [hidden] and [address]");
}
