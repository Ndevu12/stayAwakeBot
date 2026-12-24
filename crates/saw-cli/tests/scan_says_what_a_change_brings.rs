//! Tests that `saw scan --base` tells the findings the base already has from the ones a change brings, and counts a doubtful one as brought.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::Path;

use saw_platform::sandbox::Isolated;
use serde_json::Value;
use support::advisory_shelf::advisory_database;
use support::payload_repository::{git, loader_line, repository, saw};

const BASE: &str = "refs/remotes/origin/main";

fn commit(sandbox: &Isolated, repo: &Path, files: &[(&str, &str)]) -> String {
    for (name, text) in files {
        fs::write(repo.join(name), text).unwrap();
    }
    git(sandbox, repo, &["add", "-A"]);
    git(sandbox, repo, &["commit", "-q", "-m", "change"]);
    git(sandbox, repo, &["rev-parse", "HEAD"])
}

/// Make a merge that brings a payload neither side had, then a commit that deletes the file. Gives the commit before the merge.
fn payload_merge(sandbox: &Isolated, repo: &Path) -> String {
    let before = git(sandbox, repo, &["rev-parse", "HEAD"]);
    git(sandbox, repo, &["checkout", "-q", "-b", "side"]);
    commit(sandbox, repo, &[("side.txt", "side\n")]);
    git(sandbox, repo, &["checkout", "-q", "main"]);
    commit(sandbox, repo, &[("main.txt", "main\n")]);
    git(sandbox, repo, &["merge", "-q", "--no-commit", "--no-ff", "side"]);
    commit(sandbox, repo, &[("tool.js", &loader_line())]);
    fs::remove_file(repo.join("tool.js")).unwrap();
    commit(sandbox, repo, &[("main.txt", "after\n")]);
    before
}

/// Scan a repository against a base, giving the base in the report and each finding's path with whether the base has it.
fn compared(sandbox: &Isolated, repo: &Path, base: &str) -> (Value, Vec<(String, Option<bool>)>) {
    compared_in(sandbox, repo, ".", ".", base)
}

/// Scan a path in a repository against a base, and read the result of the target judged at a place in it.
fn compared_in(sandbox: &Isolated, repo: &Path, path: &str, target: &str, base: &str) -> (Value, Vec<(String, Option<bool>)>) {
    let done = saw(sandbox, repo, &["scan", path, "--json", "--base", base], None);
    let document: Value = serde_json::from_slice(&done.stdout).unwrap_or_else(|_| panic!("{}", done.said()));
    let wanted = fs::canonicalize(repo.join(target)).unwrap();
    let judged_at = |result: &&Value| result["target"].as_str().and_then(|judged| fs::canonicalize(judged).ok()).as_ref() == Some(&wanted);
    let result = document["results"].as_array().unwrap().iter().find(judged_at).unwrap_or_else(|| panic!("no result for {target}: {}", done.said()));
    assert_eq!(result["verdict"], "infected");
    let mut findings: Vec<_> = result["findings"].as_array().unwrap().iter().map(|found| (found["path"].as_str().unwrap().to_string(), found["pre_existing"].as_bool())).collect();
    findings.sort();
    findings.dedup();
    (result["base"].clone(), findings)
}

fn paths(expected: &[(&str, bool)]) -> Vec<(String, Option<bool>)> {
    expected.iter().map(|(path, there)| (path.to_string(), Some(*there))).collect()
}

#[test]
fn a_finding_in_an_untouched_file_is_in_the_base_and_one_in_a_new_or_edited_file_is_not() {
    let sandbox = Isolated::new("base-files").unwrap();
    let repo = repository(&sandbox);
    let base = commit(&sandbox, &repo, &[("edited.js", &loader_line()), ("old.js", &loader_line())]);
    git(&sandbox, &repo, &["update-ref", BASE, "HEAD"]);
    commit(&sandbox, &repo, &[("edited.js", &format!("{}// more\n", loader_line())), ("new.js", &loader_line())]);
    let (told, findings) = compared(&sandbox, &repo, BASE);
    assert_eq!((told["ref"].as_str(), told["commit"].as_str()), (Some(BASE), Some(base.as_str())));
    assert_eq!(findings, paths(&[("edited.js", false), ("new.js", false), ("old.js", true)]));
    let report = String::from_utf8(saw(&sandbox, &repo, &["scan", ".", "--base", BASE], None).stdout).unwrap();
    assert!(report.contains("already in the base") && report.contains("brought by this change") && report.contains(&format!("Compared with {BASE}")), "{report}");
}

#[test]
fn a_bare_repository_is_compared_by_the_files_its_head_holds() {
    let sandbox = Isolated::new("base-bare").unwrap();
    let repo = repository(&sandbox);
    commit(&sandbox, &repo, &[("old.js", &loader_line())]);
    git(&sandbox, &repo, &["branch", "base"]);
    commit(&sandbox, &repo, &[("new.js", &loader_line())]);
    git(&sandbox, &repo, &["clone", "-q", "--bare", ".", "../bare.git"]);
    let (_, findings) = compared(&sandbox, &repo.with_file_name("bare.git"), "refs/heads/base");
    assert_eq!(findings, paths(&[("new.js", false), ("old.js", true)]));
}

#[test]
fn a_payload_merge_is_in_the_base_only_when_the_history_of_the_base_holds_it() {
    let sandbox = Isolated::new("base-merge").unwrap();
    let repo = repository(&sandbox);
    let before = payload_merge(&sandbox, &repo);
    git(&sandbox, &repo, &["update-ref", BASE, "HEAD"]);
    git(&sandbox, &repo, &["checkout", "-q", "-b", "feature"]);
    commit(&sandbox, &repo, &[("feature.txt", "mine\n")]);
    let standing = |base: &str| compared(&sandbox, &repo, base).1.into_iter().map(|(_, there)| there).collect::<Vec<_>>();
    assert_eq!(standing(BASE), [Some(true)]);
    assert_eq!(standing(&before), [Some(false)]);
    git(&sandbox, &repo, &["replace", &before, "main"]);
    assert_eq!(standing(&before), [Some(false)], "a replacement ref");
    git(&sandbox, &repo, &["replace", "-d", &before]);
    fs::create_dir_all(repo.join(".git/info")).unwrap();
    fs::write(repo.join(".git/info/grafts"), format!("{before} {}\n", git(&sandbox, &repo, &["rev-parse", "main"]))).unwrap();
    assert_eq!(standing(&before), [Some(false)], "a graft");
    fs::remove_file(repo.join(".git/info/grafts")).unwrap();
    fs::write(repo.join(".git/shallow"), format!("{before}\n")).unwrap();
    assert_eq!(standing(BASE), [Some(false)], "a shallow clone");
}

#[test]
fn a_tag_or_a_branch_with_the_name_of_the_base_is_never_taken_for_it() {
    let sandbox = Isolated::new("base-names").unwrap();
    let repo = repository(&sandbox);
    let clean = git(&sandbox, &repo, &["rev-parse", "HEAD"]);
    commit(&sandbox, &repo, &[("tool.js", &loader_line())]);
    for place in ["refs/tags", "refs/heads", "refs"] {
        git(&sandbox, &repo, &["update-ref", &format!("{place}/{BASE}"), "HEAD"]);
    }
    let (told, findings) = compared(&sandbox, &repo, BASE);
    assert_eq!((told["commit"].is_null(), findings), (true, paths(&[("tool.js", false)])));
    git(&sandbox, &repo, &["update-ref", BASE, &clean]);
    let (told, findings) = compared(&sandbox, &repo, BASE);
    assert_eq!((told["commit"].as_str(), findings), (Some(clean.as_str()), paths(&[("tool.js", false)])));
    for short in ["main", "origin/main", "HEAD", &clean[..12], "refs/"] {
        let refused = saw(&sandbox, &repo, &["scan", ".", "--base", short], None);
        assert!(refused.stdout.is_empty() && refused.said().contains("--base takes a whole name"), "{short}: {}", refused.said());
    }
}

#[test]
fn a_bad_package_is_in_the_base_when_its_lockfile_names_the_same_version() {
    let sandbox = Isolated::new("base-lockfile").unwrap();
    let repo = repository(&sandbox);
    advisory_database(&sandbox);
    let lockfile = |packages: &[&str]| {
        let entries: Vec<String> = packages.iter().map(|name| format!(r#""node_modules/{name}": {{"version": "1.0.0"}}"#)).collect();
        format!("{{\"lockfileVersion\": 3, \"packages\": {{{}}}}}\n", entries.join(", "))
    };
    commit(&sandbox, &repo, &[("package-lock.json", &lockfile(&["left-pad"]))]);
    let clean = git(&sandbox, &repo, &["rev-parse", "HEAD"]);
    commit(&sandbox, &repo, &[("package-lock.json", &lockfile(&["known-bad"]))]);
    git(&sandbox, &repo, &["update-ref", BASE, "HEAD"]);
    commit(&sandbox, &repo, &[("package-lock.json", &lockfile(&["known-bad", "left-pad"]))]);
    assert_eq!(compared(&sandbox, &repo, BASE).1, paths(&[("package-lock.json", true)]));
    assert_eq!(compared(&sandbox, &repo, &clean).1, paths(&[("package-lock.json", false)]));
}

#[test]
fn a_repository_the_change_brings_never_supplies_the_base() {
    let sandbox = Isolated::new("base-nested").unwrap();
    let repo = repository(&sandbox);
    fs::create_dir_all(repo.join("packages/app")).unwrap();
    commit(&sandbox, &repo, &[("packages/app/index.js", "module.exports = 1;\n")]);
    git(&sandbox, &repo, &["update-ref", BASE, "HEAD"]);
    commit(&sandbox, &repo, &[("packages/app/tool.js", &loader_line())]);
    git(&sandbox, &repo, &["update-ref", "refs/heads/told", "HEAD"]);
    git(&sandbox, &repo, &["clone", "-q", "--bare", ".", "packages/nested"]);
    let nested = repo.join("packages/nested");
    git(&sandbox, &nested, &["update-ref", BASE, "refs/heads/told"]);
    assert_eq!(compared_in(&sandbox, &repo, "packages", "packages/nested", BASE).1, paths(&[("packages/app/tool.js", true)]), "before the change commits it");
    assert_eq!(compared_in(&sandbox, &repo, "packages", "packages", BASE).1, paths(&[("packages/app/tool.js", false)]), "the folder's own files");
    commit(&sandbox, &repo, &[]);
    let (told, findings) = compared_in(&sandbox, &repo, "packages", "packages/nested", BASE);
    assert_eq!((told["commit"].is_null(), findings), (true, paths(&[("packages/app/tool.js", false)])));
    assert_eq!(compared(&sandbox, &repo, BASE).1, paths(&[("packages/app/tool.js", false)]));
}

#[test]
fn a_file_an_old_merge_added_counts_as_brought_when_the_change_puts_it_back() {
    let sandbox = Isolated::new("base-restored").unwrap();
    let repo = repository(&sandbox);
    payload_merge(&sandbox, &repo);
    git(&sandbox, &repo, &["update-ref", BASE, "HEAD"]);
    assert!(compared(&sandbox, &repo, BASE).1.iter().all(|(_, there)| *there == Some(true)));
    commit(&sandbox, &repo, &[("tool.js", &loader_line())]);
    assert!(compared(&sandbox, &repo, BASE).1.iter().all(|(_, there)| *there == Some(false)));
}

#[test]
fn an_untouched_file_checked_out_with_other_line_endings_and_an_untouched_link_are_in_the_base() {
    let sandbox = Isolated::new("base-endings").unwrap();
    let repo = repository(&sandbox);
    std::os::unix::fs::symlink(".git/hooks/post-checkout", repo.join("way-out")).unwrap();
    commit(&sandbox, &repo, &[(".gitattributes", "*.js text eol=crlf\n"), ("old.js", &format!("{}\n", loader_line()))]);
    git(&sandbox, &repo, &["update-ref", BASE, "HEAD"]);
    fs::remove_file(repo.join("old.js")).unwrap();
    git(&sandbox, &repo, &["checkout", "-q", "--", "old.js"]);
    assert!(fs::read_to_string(repo.join("old.js")).unwrap().contains("\r\n"));
    assert_eq!(compared(&sandbox, &repo, BASE).1, paths(&[("old.js", true), ("way-out", true)]));
    fs::remove_file(repo.join("way-out")).unwrap();
    std::os::unix::fs::symlink(".git/hooks/post-merge", repo.join("way-out")).unwrap();
    commit(&sandbox, &repo, &[]);
    assert_eq!(compared(&sandbox, &repo, BASE).1, paths(&[("old.js", true), ("way-out", false)]));
}

#[test]
fn a_link_is_in_the_base_until_the_change_edits_the_file_it_leads_to() {
    let sandbox = Isolated::new("base-linked-file").unwrap();
    let repo = repository(&sandbox);
    fs::create_dir(repo.join("lib")).unwrap();
    std::os::unix::fs::symlink("lib/x.js", repo.join("linked.js")).unwrap();
    commit(&sandbox, &repo, &[("lib/x.js", &loader_line())]);
    git(&sandbox, &repo, &["update-ref", BASE, "HEAD"]);
    commit(&sandbox, &repo, &[("other.txt", "text\n")]);
    assert_eq!(compared(&sandbox, &repo, BASE).1, paths(&[("lib/x.js", true), ("linked.js", true)]));
    commit(&sandbox, &repo, &[("lib/x.js", &format!("{}\nrequire('./y');\n", loader_line()))]);
    assert_eq!(compared(&sandbox, &repo, BASE).1, paths(&[("lib/x.js", false), ("linked.js", false)]));
}

#[test]
fn a_package_left_out_of_a_lockfile_by_the_change_is_brought_by_it() {
    let sandbox = Isolated::new("base-ghost").unwrap();
    let repo = repository(&sandbox);
    let locked = |names: &[&str]| names.iter().map(|name| format!("{name}@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/{name}/-/{name}-1.0.0.tgz\"\n\n")).collect::<String>();
    fs::create_dir_all(repo.join("node_modules/foo")).unwrap();
    commit(&sandbox, &repo, &[("node_modules/foo/package.json", "{\"name\": \"foo\", \"version\": \"1.0.0\"}\n"), ("yarn.lock", &locked(&["bar", "foo"])), ("old.js", &loader_line())]);
    git(&sandbox, &repo, &["update-ref", BASE, "HEAD"]);
    commit(&sandbox, &repo, &[("yarn.lock", &locked(&["bar"]))]);
    let findings = compared(&sandbox, &repo, BASE).1;
    assert!(findings.contains(&("node_modules/foo/package.json".to_string(), Some(false))), "{findings:?}");
}

#[test]
fn a_finding_the_allowlist_accepts_says_whether_the_base_has_it() {
    let sandbox = Isolated::new("base-accepted").unwrap();
    let repo = repository(&sandbox);
    commit(&sandbox, &repo, &[("old.js", &loader_line())]);
    git(&sandbox, &repo, &["update-ref", BASE, "HEAD"]);
    commit(&sandbox, &repo, &[("new.js", &loader_line())]);
    let config = repo.with_file_name("operator.yml");
    fs::write(&config, "allowlist:\n- signature: loader-global-bang\n").unwrap();
    let done = saw(&sandbox, &repo, &["scan", ".", "--json", "--base", BASE, "-c", config.to_str().unwrap()], None);
    let document: Value = serde_json::from_slice(&done.stdout).unwrap_or_else(|_| panic!("{}", done.said()));
    let mut accepted: Vec<_> = document["results"][0]["accepted"].as_array().unwrap().iter().map(|found| (found["path"].as_str().unwrap().to_string(), found["pre_existing"].as_bool())).collect();
    accepted.sort();
    assert_eq!(accepted, paths(&[("new.js", false), ("old.js", true)]));
}
