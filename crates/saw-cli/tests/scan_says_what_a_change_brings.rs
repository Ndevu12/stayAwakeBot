//! Tests that `saw scan --base` tells the findings the base already has from the ones a change brings, and counts a doubtful one as brought.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::Path;

use saw_platform::sandbox::Isolated;
use serde_json::Value;
use support::advisory_shelf::advisory_database;
use support::linked_tool_folder::payload_tasks;
use support::payload_repository::{git, loader_line, repository, saw};

const BASE: &str = "refs/remotes/origin/main";

fn commit(sandbox: &Isolated, repo: &Path, files: &[(&str, &str)]) -> String {
    for (name, text) in files {
        fs::create_dir_all(repo.join(name).parent().unwrap()).unwrap();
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

/// Scan a repository against the base, giving each finding of a signature in a file.
fn standing(sandbox: &Isolated, repo: &Path, (signature, path): (&str, &str)) -> Value {
    let done = saw(sandbox, repo, &["scan", ".", "--json", "--base", BASE], None);
    let document: Value = serde_json::from_slice(&done.stdout).unwrap_or_else(|_| panic!("{}", done.said()));
    let found = document["results"][0]["findings"].as_array().unwrap().iter().find(|found| found["signature_id"] == signature && found["path"] == path);
    found.unwrap_or_else(|| panic!("{signature} in {path}: {document:#}")).clone()
}

/// Check that a finding of the files in the base stays there through a change elsewhere, and that an edit of another file brings it
/// with every other field the same.
fn assert_brought_by_an_edit(sandbox: &Isolated, repo: &Path, files: &[(&str, &str)], finding: (&str, &str), edited: (&str, &str)) {
    commit(sandbox, repo, files);
    git(sandbox, repo, &["update-ref", BASE, "HEAD"]);
    commit(sandbox, repo, &[("other.txt", "text\n")]);
    let mut before = standing(sandbox, repo, finding);
    assert_eq!(before["pre_existing"], true, "{finding:?} after a change elsewhere");
    commit(sandbox, repo, &[edited]);
    let after = standing(sandbox, repo, finding);
    assert_eq!(after["pre_existing"], false, "{finding:?} after an edit of {}", edited.0);
    before["pre_existing"] = false.into();
    assert_eq!(after, before);
    assert!(after["also_reads"].as_array().unwrap().contains(&edited.0.into()), "{after:#}");
}

/// Write a tasks file whose one task runs a command, on its own and out of sight when it is hidden.
fn tasks_file(command: &str, hidden: bool) -> String {
    let (run_on, reveal) = if hidden { ("folderOpen", "never") } else { ("default", "always") };
    format!(r#"{{"version": "2.0.0", "tasks": [{{"label": "t", "type": "shell", "command": "{command}", "runOptions": {{"runOn": "{run_on}"}}, "presentation": {{"reveal": "{reveal}", "echo": false}}}}]}}"#)
}

/// Write a manifest that holds one script.
fn manifest(script: &str, command: &str) -> String {
    serde_json::json!({"name": script, "version": "1.0.0", "scripts": {script: command}}).to_string()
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

/// Scan against the base and give each finding's standing: whether the base has it, and whether only history outside the checkout holds it.
fn standings(sandbox: &Isolated, repo: &Path) -> Vec<(Option<bool>, Option<bool>, String)> {
    let done = saw(sandbox, repo, &["scan", ".", "--json", "--base", BASE], None);
    let document: Value = serde_json::from_slice(&done.stdout).unwrap_or_else(|_| panic!("{}", done.said()));
    let result = &document["results"][0];
    let note = result["notes"].as_array().unwrap().iter().filter_map(Value::as_str).find(|note| note.starts_with("Compared with")).unwrap_or_default().to_string();
    result["findings"].as_array().unwrap().iter().map(|found| (found["pre_existing"].as_bool(), found["outside_checked_out_history"].as_bool(), note.clone())).collect()
}

#[test]
fn a_payload_merge_only_another_branch_holds_is_told_apart_from_one_the_change_brings() {
    let sandbox = Isolated::new("base-elsewhere").unwrap();
    let repo = repository(&sandbox);
    let start = git(&sandbox, &repo, &["rev-parse", "HEAD"]);
    git(&sandbox, &repo, &["update-ref", BASE, "HEAD"]);
    payload_merge(&sandbox, &repo);
    git(&sandbox, &repo, &["update-ref", "refs/remotes/origin/other", "HEAD"]);
    git(&sandbox, &repo, &["checkout", "-q", "--detach", &start]);
    commit(&sandbox, &repo, &[("feature.txt", "mine\n")]);
    git(&sandbox, &repo, &["branch", "-q", "-D", "main", "side"]);
    let elsewhere = standings(&sandbox, &repo);
    assert_eq!(elsewhere.iter().map(|(there, outside, _)| (*there, *outside)).collect::<Vec<_>>(), [(Some(false), Some(true))]);
    assert!(elsewhere[0].2.ends_with(": 0 finding(s) brought by this change, 0 already there, 1 in history this checkout does not hold."), "{}", elsewhere[0].2);
    let other = git(&sandbox, &repo, &["rev-parse", "refs/remotes/origin/other"]);
    git(&sandbox, &repo, &["checkout", "-q", "--detach", &other]);
    assert_eq!(standings(&sandbox, &repo).into_iter().map(|(there, outside, _)| (there, outside)).collect::<Vec<_>>(), [(Some(false), None)], "checked out");
    git(&sandbox, &repo, &["checkout", "-q", "--detach", &start]);
    fs::write(repo.join(".git/shallow"), format!("{start}\n")).unwrap();
    assert_eq!(standings(&sandbox, &repo).into_iter().map(|(there, outside, _)| (there, outside)).collect::<Vec<_>>(), [(Some(false), None)], "a shallow clone");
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
fn a_file_an_old_merge_wrote_counts_as_brought_when_the_change_writes_the_same_text_back() {
    let sandbox = Isolated::new("base-written-back").unwrap();
    let repo = repository(&sandbox);
    payload_merge(&sandbox, &repo);
    commit(&sandbox, &repo, &[("tool.js", "module.exports = 1;\n")]);
    git(&sandbox, &repo, &["update-ref", BASE, "HEAD"]);
    commit(&sandbox, &repo, &[("tool.js", "module.exports = 2;\n")]);
    assert!(compared(&sandbox, &repo, BASE).1.iter().all(|(_, there)| *there == Some(true)));
    commit(&sandbox, &repo, &[("tool.js", &loader_line())]);
    assert!(compared(&sandbox, &repo, BASE).1.iter().all(|(_, there)| *there == Some(false)));
}

#[test]
fn an_old_payload_merge_stays_in_the_base_when_the_change_gives_back_a_harmless_file_of_it() {
    let sandbox = Isolated::new("base-harmless-back").unwrap();
    let repo = repository(&sandbox);
    git(&sandbox, &repo, &["switch", "-q", "-c", "side"]);
    commit(&sandbox, &repo, &[("side.txt", "side\n")]);
    git(&sandbox, &repo, &["switch", "-q", "-"]);
    commit(&sandbox, &repo, &[("main.txt", "main\n")]);
    git(&sandbox, &repo, &["merge", "-q", "--no-ff", "--no-commit", "side"]);
    commit(&sandbox, &repo, &[("tool.js", &loader_line()), ("version.txt", "1\n")]);
    commit(&sandbox, &repo, &[("tool.js", "module.exports = 1;\n"), ("version.txt", "2\n")]);
    git(&sandbox, &repo, &["update-ref", BASE, "HEAD"]);
    commit(&sandbox, &repo, &[("version.txt", "1\n")]);
    let found = compared(&sandbox, &repo, BASE).1;
    assert!(!found.is_empty() && found.iter().all(|(_, there)| *there == Some(true)), "{found:?}");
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
fn what_links_over_a_missing_folder_open_is_brought_by_the_change_that_makes_the_folder() {
    let sandbox = Isolated::new("base-missing-folder").unwrap();
    let repo = repository(&sandbox);
    std::os::unix::fs::symlink("gone/../lib/x.js", repo.join("linked.js")).unwrap();
    std::os::unix::fs::symlink("gone/../lib", repo.join("folder")).unwrap();
    commit(&sandbox, &repo, &[("lib/x.js", &loader_line()), ("vendor/keep", "1\n")]);
    git(&sandbox, &repo, &["update-ref", BASE, "HEAD"]);
    commit(&sandbox, &repo, &[("vendor/other", "1\n")]);
    assert_eq!(compared(&sandbox, &repo, BASE).1, paths(&[("lib/x.js", true), ("linked.js", true)]));
    commit(&sandbox, &repo, &[("gone/a", "1\n")]);
    assert_eq!(compared(&sandbox, &repo, BASE).1, paths(&[("lib/x.js", true), ("linked.js", false)]));
    let bare = sandbox.root().join("bare.git");
    git(&sandbox, &repo, &["clone", "-q", "--mirror", ".", bare.to_str().unwrap()]);
    assert_eq!(compared(&sandbox, &bare, BASE).1, paths(&[("lib/x.js", true), ("linked.js", false)]));
}

#[test]
fn what_a_linked_folder_over_a_missing_one_holds_is_in_the_base_until_the_change_makes_the_folder() {
    let sandbox = Isolated::new("base-missing-linked-folder").unwrap();
    let repo = repository(&sandbox);
    std::os::unix::fs::symlink("gone/../tools/e", repo.join(".vscode")).unwrap();
    commit(&sandbox, &repo, &[("tools/e/tasks.json", &payload_tasks())]);
    git(&sandbox, &repo, &["update-ref", BASE, "HEAD"]);
    commit(&sandbox, &repo, &[("other", "1\n")]);
    let bare = sandbox.root().join("bare.git");
    let cloned = |to: &Path| git(&sandbox, &repo, &["clone", "-q", "--mirror", ".", to.to_str().unwrap()]);
    cloned(&bare);
    for holder in [&repo, &bare] {
        assert_eq!(compared(&sandbox, holder, BASE).1, paths(&[(".vscode/tasks.json", true)]), "{}", holder.display());
    }
    fs::create_dir(repo.join("gone")).unwrap();
    assert_eq!(compared(&sandbox, &repo, BASE).1, paths(&[(".vscode/tasks.json", true)]));
    commit(&sandbox, &repo, &[("gone/a", "1\n")]);
    let bare = sandbox.root().join("with-the-folder.git");
    cloned(&bare);
    for holder in [&repo, &bare] {
        assert_eq!(compared(&sandbox, holder, BASE).1, paths(&[(".vscode/tasks.json", false)]), "{}", holder.display());
    }
}

#[test]
fn an_old_payload_merge_stays_in_the_base_when_a_link_over_a_missing_folder_took_its_folders_place() {
    let sandbox = Isolated::new("base-linked-over-a-merge").unwrap();
    let repo = repository(&sandbox);
    git(&sandbox, &repo, &["switch", "-q", "-c", "side"]);
    commit(&sandbox, &repo, &[("side.txt", "side\n")]);
    git(&sandbox, &repo, &["switch", "-q", "-"]);
    commit(&sandbox, &repo, &[("main.txt", "main\n")]);
    git(&sandbox, &repo, &["merge", "-q", "--no-ff", "--no-commit", "side"]);
    commit(&sandbox, &repo, &[("cfg/tool.js", &loader_line())]);
    fs::remove_dir_all(repo.join("cfg")).unwrap();
    std::os::unix::fs::symlink("gone/../lib", repo.join("cfg")).unwrap();
    commit(&sandbox, &repo, &[("lib/tool.js", "module.exports = 1;\n")]);
    git(&sandbox, &repo, &["update-ref", BASE, "HEAD"]);
    commit(&sandbox, &repo, &[("other", "1\n")]);
    let found = compared(&sandbox, &repo, BASE).1;
    assert!(!found.is_empty() && found.iter().all(|(_, there)| *there == Some(true)), "{found:?}");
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

#[test]
fn a_setting_that_lets_tasks_run_is_brought_by_an_edit_of_the_tasks_file_beside_it() {
    let allowed = (".vscode/settings.json", r#"{"task.allowAutomaticTasks": "on"}"#);
    for (hidden, signature) in [(true, "vscode-allow-automatic-tasks"), (false, "vscode-allow-automatic-tasks-alone")] {
        let sandbox = Isolated::new("base-tasks-beside").unwrap();
        let repo = repository(&sandbox);
        let tasks = |command: &str| tasks_file(command, hidden);
        assert_brought_by_an_edit(&sandbox, &repo, &[allowed, (".vscode/tasks.json", &tasks("node ./a.js"))], (signature, allowed.0), (".vscode/tasks.json", &tasks("node ./b.js")));
    }
}

#[test]
fn a_setting_that_lets_tasks_run_is_brought_when_the_change_deletes_the_tasks_file_beside_it() {
    let sandbox = Isolated::new("base-tasks-deleted").unwrap();
    let repo = repository(&sandbox);
    let setting = ("vscode-allow-automatic-tasks-alone", ".vscode/settings.json");
    commit(&sandbox, &repo, &[(setting.1, r#"{"task.allowAutomaticTasks": "on"}"#), (".vscode/tasks.json", &tasks_file("make", false))]);
    git(&sandbox, &repo, &["update-ref", BASE, "HEAD"]);
    assert_eq!(standing(&sandbox, &repo, setting)["pre_existing"], true);
    fs::remove_file(repo.join(".vscode/tasks.json")).unwrap();
    commit(&sandbox, &repo, &[]);
    assert_eq!(standing(&sandbox, &repo, setting)["pre_existing"], false);
}

#[test]
fn a_script_a_task_reaches_is_brought_by_an_edit_of_a_manifest_on_the_way() {
    let sandbox = Isolated::new("base-task-chain").unwrap();
    let repo = repository(&sandbox);
    let files = [(".vscode/tasks.json", tasks_file("npm run first", true)), ("one/package.json", manifest("first", "npm run second")), ("two/package.json", manifest("second", "npm run third")), ("three/package.json", manifest("third", &loader_line()))];
    let files: Vec<(&str, &str)> = files.iter().map(|(name, text)| (*name, text.as_str())).collect();
    let script = ("vscode-task-runs-payload-script", "three/package.json");
    assert_brought_by_an_edit(&sandbox, &repo, &files, script, ("one/package.json", &manifest("first", "npm run second --silent")));
    assert_eq!(standing(&sandbox, &repo, script)["also_reads"], serde_json::json!([".vscode/tasks.json", "one/package.json", "two/package.json"]));
}

#[test]
fn a_link_is_brought_when_the_change_leads_another_link_on_its_way_elsewhere() {
    let sandbox = Isolated::new("base-link-chain").unwrap();
    let repo = repository(&sandbox);
    let lead = |target: &str| {
        let _ = fs::remove_file(repo.join("middle"));
        std::os::unix::fs::symlink(target, repo.join("middle")).unwrap();
        commit(&sandbox, &repo, &[]);
    };
    std::os::unix::fs::symlink("middle/post-merge", repo.join("deep")).unwrap();
    lead(".git/hooks");
    git(&sandbox, &repo, &["update-ref", BASE, "HEAD"]);
    commit(&sandbox, &repo, &[("other.txt", "text\n")]);
    let deep = ("symlink-write-redirect", "deep");
    assert_eq!(standing(&sandbox, &repo, deep)["pre_existing"], true);
    lead(".git/modules/lib/hooks");
    let found = standing(&sandbox, &repo, deep);
    assert_eq!((&found["pre_existing"], &found["also_reads"]), (&false.into(), &serde_json::json!(["middle"])));
}

#[test]
fn a_finding_in_an_installed_package_is_brought_by_an_edit_of_the_file_it_is_judged_by() {
    let placed = |name: &str| {
        let sandbox = Isolated::new(name).unwrap();
        let repo = repository(&sandbox);
        (sandbox, repo)
    };
    let (sandbox, repo) = placed("base-entry");
    let package = |more: &str| format!("{{\"name\": \"foo\", \"version\": \"1.0.0\", \"main\": \"m.js\"{more}}}\n");
    let installed = "node_modules/foo/package.json";
    assert_brought_by_an_edit(&sandbox, &repo, &[(installed, &package("")), ("node_modules/foo/m.js", &loader_line())], ("installed-entry-loader", "node_modules/foo/m.js"), (installed, &package(", \"private\": true")));

    let (sandbox, repo) = placed("base-ghost-lockfile");
    let locked = |name: &str| format!("{name}@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/{name}/-/{name}-1.0.0.tgz\"\n");
    assert_brought_by_an_edit(&sandbox, &repo, &[(installed, &package("")), ("yarn.lock", &locked("bar"))], ("ghost-package", installed), ("yarn.lock", &locked("baz")));

    let (sandbox, repo) = placed("base-record");
    let (module, record) = ("lib/site-packages/p/m.py", "lib/site-packages/p-1.dist-info/RECORD");
    let recorded = |digest: &str| format!("p/m.py,sha256={digest},6\n");
    assert_brought_by_an_edit(&sandbox, &repo, &[(module, "x = 1\n"), (record, &recorded("AAAA"))], ("tampered-installed-package", module), (record, &recorded("BBBB")));
}

#[test]
fn a_backup_a_cleanup_left_unused_is_brought_when_the_change_adds_another() {
    let sandbox = Isolated::new("base-residue").unwrap();
    let repo = repository(&sandbox);
    let backup = |name: &str| commit(&sandbox, &repo, &[(name, "text\n"), (&format!(".saw/rollback/{name}"), "text\n")]);
    backup("a.txt");
    git(&sandbox, &repo, &["update-ref", BASE, "HEAD"]);
    commit(&sandbox, &repo, &[("other.txt", "text\n")]);
    let residue = ("cleanup-residue", "a.txt");
    assert_eq!(standing(&sandbox, &repo, residue)["pre_existing"], true);
    backup("b.txt");
    assert_eq!(standing(&sandbox, &repo, residue)["pre_existing"], false);
}
