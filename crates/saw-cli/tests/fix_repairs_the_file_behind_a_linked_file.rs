//! Tests that a fix repairs the file a link at a tool's file name leads to, and names one it leaves on the disk.

#![cfg(unix)]

mod support;

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::linked_tool_folder::{committed, linked, payload_tasks, scanned, written};
use support::payload_repository::{git, ran, repository, saw};
use support::running::real_git;

const NAME: &str = ".vscode/tasks.json";
const FILE: &str = "tools/t.json";
const STILL_OPENED: &str = "your staged changes open an infected file, take it out before you commit: tools/t.json (opened as .vscode/tasks.json)";
const NOT_CLEAN: &str = "your checkout is not clean; 1 infected file(s) a removed link led to are still on your disk";

/// Make a repository in a sandbox whose operator has a name for commits.
fn sandboxed(name: &str) -> (Isolated, PathBuf) {
    let sandbox = Isolated::new(name).unwrap();
    let repo = repository(&sandbox);
    git(&sandbox, &repo, &["config", "user.name", "Operator"]);
    git(&sandbox, &repo, &["config", "user.email", "operator@example.invalid"]);
    (sandbox, repo)
}

/// Run a git command that leaves the staged changes with a conflict.
fn conflicting(sandbox: &Isolated, repo: &Path, args: &[&str]) {
    let done = ran(sandbox, &real_git(sandbox), args, repo, None);
    assert!(!done.success() && !git(sandbox, repo, &["ls-files", "-u"]).is_empty(), "git {args:?}: {}", done.said());
}

/// Accept the payload at its own path in the operator's config, giving the config.
fn accepted(repo: &Path) -> String {
    accepted_at(repo, FILE)
}

/// Accept the payload at one path in the operator's config, giving the config.
fn accepted_at(repo: &Path, path: &str) -> String {
    let config = repo.with_file_name("saw.yml");
    fs::write(&config, ["allowlist:\n  - signature: vscode-task-", "runs-font\n    path_glob: '", path, "'\n"].concat()).unwrap();
    config.to_str().unwrap().to_string()
}

#[test]
fn the_payload_a_linked_tasks_file_leads_to_is_removed_and_the_link_stays() {
    let (sandbox, repo) = sandboxed("fix-linked-file");
    written(&repo, FILE, &payload_tasks());
    linked(&repo, "../tools/t.json", NAME);
    committed(&sandbox, &repo);
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(said.contains("prepared 1 change(s)") && said.contains("changed behind a link: tools/t.json (opened as .vscode/tasks.json)"), "{said}");
    assert!(!repo.join(FILE).exists() && repo.join(NAME).is_symlink() && !said.contains("is in your checkout too"), "{said}");
    assert_eq!(git(&sandbox, &repo, &["diff", "--name-status", "main", "security/auto-clean-main"]), format!("D\t{FILE}"));
    assert_eq!(scanned(&sandbox, &repo).0, "clean");
}

#[test]
fn an_infected_file_a_removed_link_led_to_is_named_and_the_checkout_is_not_called_clean() {
    for outside in [true, false] {
        let (sandbox, repo) = sandboxed(&format!("fix-linked-file-left-{outside}"));
        let file = if outside { repo.with_file_name("mine").join("t.json") } else { repo.join(FILE) };
        written(file.parent().unwrap(), "t.json", &payload_tasks());
        written(&repo, ".gitignore", "tools/\n");
        linked(&repo, if outside { "../../mine/t.json" } else { "../tools/t.json" }, NAME);
        committed(&sandbox, &repo);
        let said = saw(&sandbox, &repo, &["fix", "."], None).said();
        assert!(said.contains(NOT_CLEAN) && !said.contains("your checkout is cleaned"), "{said}");
        assert!(said.contains(&format!("read this file, and delete it when nothing needs it: {} (was opened as {NAME})", file.display())), "{said}");
        assert!(file.exists() && !repo.join(NAME).is_symlink());
    }
}

#[test]
fn the_file_of_a_link_you_deleted_or_replaced_without_a_commit_is_named() {
    for (at, (link, file, target)) in [(NAME, FILE, "../tools/t.json"), (".vscode", "tools/e/tasks.json", "tools/e")].into_iter().enumerate() {
        for change in ["deleted", "replaced", "on-your-branch"] {
            let (sandbox, repo) = sandboxed(&format!("fix-linked-file-{change}-{at}"));
            written(&repo, "a.js", "1\n");
            committed(&sandbox, &repo);
            if change == "on-your-branch" {
                git(&sandbox, &repo, &["switch", "-qc", "feature"]);
            }
            written(&repo, file, &payload_tasks());
            linked(&repo, target, link);
            committed(&sandbox, &repo);
            fs::remove_file(repo.join(link)).unwrap();
            if change == "replaced" {
                written(&repo, NAME, "{}\n");
            }
            let before = git(&sandbox, &repo, &["status", "--porcelain"]);
            let said = saw(&sandbox, &repo, &["fix", "."], None).said();
            assert!(said.contains(NOT_CLEAN) && said.contains("your history still carries it"), "{change} {link}: {said}");
            assert!(said.contains(&format!("{} (was opened as {NAME})", repo.join(file).display())), "{change} {link}: {said}");
            assert_eq!((repo.join(file).exists(), git(&sandbox, &repo, &["status", "--porcelain"])), (true, before), "{change} {link}: {said}");
        }
    }
}

#[test]
fn a_link_you_deleted_names_no_file_that_is_gone_clean_or_accepted() {
    for change in ["gone", "clean", "accepted"] {
        let (sandbox, repo) = sandboxed(&format!("fix-linked-file-none-{change}"));
        written(&repo, FILE, &payload_tasks());
        linked(&repo, "../tools/t.json", NAME);
        committed(&sandbox, &repo);
        fs::remove_file(repo.join(NAME)).unwrap();
        match change {
            "gone" => fs::remove_file(repo.join(FILE)).unwrap(),
            "clean" => written(&repo, FILE, "{}\n"),
            _ => {}
        }
        let config = accepted(&repo);
        let args = if change == "accepted" { &["fix", "--config", &config, "."][..] } else { &["fix", "."] };
        let said = saw(&sandbox, &repo, args, None).said();
        assert!(!said.contains("not clean") && !said.contains("read this file"), "{change}: {said}");
        assert_eq!(said.contains("your history still carries it"), change != "accepted", "{change}: {said}");
    }
}

/// Stage an infected file and a link that gives it a tool's name, in a repository whose commits hold neither.
fn staged_behind_a_link(name: &str, link: &str, file: &str, target: &str) -> (Isolated, PathBuf) {
    let (sandbox, repo) = sandboxed(name);
    written(&repo, "a.js", "1\n");
    committed(&sandbox, &repo);
    written(&repo, file, &payload_tasks());
    linked(&repo, target, link);
    git(&sandbox, &repo, &["add", "-A"]);
    (sandbox, repo)
}

#[test]
fn a_staged_file_whose_staged_link_is_gone_leaves_your_staged_changes_and_is_named() {
    let through_a_second_link = ("fix-staged-link-second", NAME, FILE, "../middle");
    for (name, link, file, target) in [("fix-staged-link", NAME, FILE, "../tools/t.json"), ("fix-staged-link-folder", ".vscode", "tools/e/tasks.json", "tools/e"), through_a_second_link] {
        for change in ["deleted", "replaced"] {
            let (sandbox, repo) = staged_behind_a_link(&format!("{name}-{change}"), link, file, target);
            linked(&repo, "tools/t.json", "middle");
            git(&sandbox, &repo, &["add", "middle"]);
            fs::remove_file(repo.join(link)).unwrap();
            if change == "replaced" {
                written(&repo, NAME, "{}\n");
            }
            let said = saw(&sandbox, &repo, &["fix", "."], None).said();
            assert!(said.contains("took 1 confirmed file(s) out of your staged changes") && said.contains(NOT_CLEAN), "{name} {change}: {said}");
            assert!(said.contains(&format!("{} (was opened as {NAME})", repo.join(file).display())), "{name} {change}: {said}");
            assert_eq!((git(&sandbox, &repo, &["ls-files", file]).as_str(), repo.join(file).exists()), ("", true), "{name} {change}: {said}");
        }
    }
}

#[test]
fn a_staged_payload_leaves_your_staged_changes_when_the_file_behind_the_link_is_gone_or_clean_by_now() {
    for change in ["gone", "clean"] {
        let (sandbox, repo) = staged_behind_a_link(&format!("fix-staged-file-{change}"), NAME, FILE, "../tools/t.json");
        if change == "gone" {
            fs::remove_file(repo.join(FILE)).unwrap();
        } else {
            written(&repo, FILE, "{}\n");
        }
        let said = saw(&sandbox, &repo, &["fix", "."], None).said();
        assert!(said.contains("took 1 confirmed file(s) out of your staged changes") && !said.contains("not clean"), "{change}: {said}");
        assert_eq!((git(&sandbox, &repo, &["ls-files", FILE]).as_str(), repo.join(NAME).is_symlink()), ("", true), "{change}: {said}");
    }
}

#[test]
fn a_file_behind_a_second_link_stays_on_your_disk_with_your_edit() {
    for state in ["staged", "committed"] {
        let (sandbox, repo) = staged_behind_a_link(&format!("fix-second-link-{state}"), NAME, FILE, "../middle");
        linked(&repo, "tools/t.json", "middle");
        git(&sandbox, &repo, &["add", "-A"]);
        if state == "committed" {
            committed(&sandbox, &repo);
        }
        let edited = format!("{}\n\n", payload_tasks());
        written(&repo, FILE, &edited);
        let done = saw(&sandbox, &repo, &["fix", "--json", "."], None);
        let (said, record) = (done.said(), String::from_utf8_lossy(&done.stdout).split_whitespace().collect::<String>());
        assert!(said.contains(NOT_CLEAN) && !said.contains("removed, because a removed link led to it"), "{state}: {said}");
        assert!(record.contains(&format!("\"removed\":[\"{NAME}\"]")), "{state}: {record}");
        assert_eq!(fs::read_to_string(repo.join(FILE)).unwrap(), edited, "{state}: {said}");
    }
}

#[test]
fn a_staged_file_is_said_to_be_removed_only_when_it_left_the_disk_or_the_staged_changes() {
    for (state, removed) in [("behind-two-links", vec![]), ("index-locked", vec![]), ("index-locked-and-on-disk", vec![FILE])] {
        let (sandbox, repo) = sandboxed(&format!("fix-staged-still-{state}"));
        written(&repo, FILE, &payload_tasks());
        if state == "behind-two-links" {
            linked(&repo, "../tools/t.json", "cfg/tasks.json");
            linked(&repo, "cfg", ".vscode");
        } else {
            linked(&repo, "../tools/t.json", NAME);
        }
        git(&sandbox, &repo, &["add", "-A"]);
        if state == "index-locked" {
            fs::remove_file(repo.join(NAME)).unwrap();
        }
        if state != "behind-two-links" {
            fs::write(repo.join(".git/index.lock"), "").unwrap();
        }
        let done = saw(&sandbox, &repo, &["fix", "--json", "."], None);
        let record: serde_json::Value = serde_json::from_slice(&done.stdout).unwrap();
        let result = &record["results"][0];
        assert!(result["removed"] == serde_json::json!(removed) && done.said().contains("your checkout is not clean"), "{state}: {result} {}", done.said());
        assert_eq!(repo.join(FILE).exists(), removed.is_empty(), "{state}: {}", done.said());
    }
}

#[test]
fn a_staged_payload_that_any_versions_of_a_conflict_open_leaves_your_staged_changes() {
    for merge in ["stash", "resolve"] {
        let (sandbox, repo) = sandboxed(&format!("fix-staged-versions-{merge}"));
        let (file, gone) = if merge == "stash" { (FILE, NAME) } else { ("tools/e/tasks.json", ".vscode") };
        if merge == "stash" {
            written(&repo, "tools/clean.json", "{}\n");
            linked(&repo, "../tools/none.json", NAME);
            committed(&sandbox, &repo);
            for (link, middle, change) in [("../tools/clean.json", "tools/clean.json", "stash"), ("../middle", FILE, "staged")] {
                fs::remove_file(repo.join(NAME)).unwrap();
                linked(&repo, link, NAME);
                linked(&repo, middle, "middle");
                if change == "stash" {
                    git(&sandbox, &repo, &["add", "-A"]);
                    git(&sandbox, &repo, &["stash", "push", "-q"]);
                }
            }
            written(&repo, FILE, &payload_tasks());
            git(&sandbox, &repo, &["add", "-A"]);
            conflicting(&sandbox, &repo, &["stash", "apply"]);
        } else {
            written(&repo, "a.js", "1\n");
            committed(&sandbox, &repo);
            git(&sandbox, &repo, &["switch", "-qc", "theirs"]);
            written(&repo, file, &payload_tasks());
            linked(&repo, "tools/e", ".vscode");
            committed(&sandbox, &repo);
            git(&sandbox, &repo, &["switch", "-q", "main"]);
            written(&repo, NAME, "{}\n");
            committed(&sandbox, &repo);
            conflicting(&sandbox, &repo, &["merge", "-s", "resolve", "theirs"]);
        }
        fs::remove_file(repo.join(gone)).unwrap();
        let said = saw(&sandbox, &repo, &["fix", "."], None).said();
        assert!(said.contains("took 1 confirmed file(s) out of your staged changes") && said.contains(NOT_CLEAN), "{merge}: {said}");
        assert_eq!((git(&sandbox, &repo, &["ls-files", file]).as_str(), repo.join(file).exists()), ("", true), "{merge}: {said}");
    }
}

#[test]
fn an_infected_file_that_the_other_side_of_a_merge_links_to_is_named() {
    for link_is_there in [true, false] {
        let (sandbox, repo) = sandboxed(&format!("fix-staged-link-merge-{link_is_there}"));
        let links_to = |file: &str| {
            _ = fs::remove_file(repo.join(NAME));
            linked(&repo, file, NAME);
            committed(&sandbox, &repo);
        };
        links_to("../tools/none.json");
        git(&sandbox, &repo, &["switch", "-qc", "theirs"]);
        written(&repo, FILE, &payload_tasks());
        links_to("../tools/t.json");
        git(&sandbox, &repo, &["switch", "-q", "main"]);
        written(&repo, "tools/clean.json", "{}\n");
        links_to("../tools/clean.json");
        git(&sandbox, &repo, &["read-tree", "-m", "-u", "--aggressive", "main~1", "main", "theirs"]);
        let versions = git(&sandbox, &repo, &["ls-files", "-u", NAME]);
        if !link_is_there {
            fs::remove_file(repo.join(NAME)).unwrap();
        }
        let said = saw(&sandbox, &repo, &["fix", "."], None).said();
        assert!(said.contains("took 1 confirmed file(s) out of your staged changes") && said.contains(NOT_CLEAN), "{link_is_there}: {said}");
        assert_eq!((git(&sandbox, &repo, &["ls-files", FILE]).as_str(), versions.lines().count()), ("", 3), "{link_is_there}: {said}");
        assert_eq!(git(&sandbox, &repo, &["ls-files", "-u", NAME]), versions, "{link_is_there}: {said}");
    }
}

/// Commit an infected file on a branch, and stage a link that gives it a tool's name.
fn staged_link_to_a_committed_file(name: &str, link: &str, file: &str, target: &str) -> (Isolated, PathBuf) {
    let (sandbox, repo) = sandboxed(name);
    written(&repo, "a.js", "1\n");
    committed(&sandbox, &repo);
    git(&sandbox, &repo, &["switch", "-qc", "feat"]);
    written(&repo, file, &payload_tasks());
    linked(&repo, "tools/t.json", "middle");
    committed(&sandbox, &repo);
    linked(&repo, target, link);
    git(&sandbox, &repo, &["add", "-A"]);
    (sandbox, repo)
}

#[test]
fn a_staged_link_to_an_infected_file_of_the_last_commit_leaves_your_staged_changes() {
    let through_a_committed_link = ("fix-new-link-second", NAME, FILE, "../middle");
    for (name, link, file, target) in [("fix-new-link", NAME, FILE, "../tools/t.json"), ("fix-new-link-folder", ".vscode", "tools/e/tasks.json", "tools/e"), through_a_committed_link] {
        for change in ["link gone", "file clean", "both gone"] {
            let (sandbox, repo) = staged_link_to_a_committed_file(&format!("{name}-{}", change.replace(' ', "-")), link, file, target);
            fs::remove_file(repo.join(link)).unwrap();
            match change {
                "file clean" => written(&repo, file, "{}\n"),
                "both gone" => fs::remove_file(repo.join(file)).unwrap(),
                _ => {}
            }
            let said = saw(&sandbox, &repo, &["fix", "."], None).said();
            assert!(said.contains("took 1 confirmed file(s) out of your staged changes"), "{name} {change}: {said}");
            assert_eq!(git(&sandbox, &repo, &["ls-files", link, file]), file, "{name} {change}: {said}");
            assert_eq!(git(&sandbox, &repo, &["diff", "--cached", "--name-only"]), "", "{name} {change}: {said}");
        }
    }
}

#[test]
fn a_committed_link_whose_second_link_is_staged_loses_the_second_one_alone() {
    let (sandbox, repo) = sandboxed("fix-new-link-behind-a-committed-one");
    written(&repo, "tools/clean.json", "{}\n");
    linked(&repo, "tools/clean.json", "middle");
    linked(&repo, "../middle", NAME);
    committed(&sandbox, &repo);
    git(&sandbox, &repo, &["switch", "-qc", "feat"]);
    written(&repo, FILE, &payload_tasks());
    committed(&sandbox, &repo);
    fs::remove_file(repo.join("middle")).unwrap();
    linked(&repo, "tools/t.json", "middle");
    git(&sandbox, &repo, &["add", "middle"]);
    fs::remove_file(repo.join("middle")).unwrap();
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(said.contains("took 1 confirmed file(s) out of your staged changes"), "{said}");
    assert_eq!(git(&sandbox, &repo, &["diff", "--cached", "--name-only"]), "", "{said}");
    assert_eq!(git(&sandbox, &repo, &["cat-file", "blob", ":middle"]), "tools/clean.json", "{said}");
}

#[test]
fn a_staged_link_to_a_harmless_or_accepted_file_of_the_last_commit_stays() {
    for file in ["harmless", "accepted"] {
        let (sandbox, repo) = staged_link_to_a_committed_file(&format!("fix-new-link-{file}"), NAME, FILE, "../tools/t.json");
        if file == "harmless" {
            git(&sandbox, &repo, &["reset", "-q"]);
            written(&repo, FILE, "{}\n");
            git(&sandbox, &repo, &["commit", "-qam", "harmless"]);
            git(&sandbox, &repo, &["add", "-A"]);
        }
        fs::remove_file(repo.join(NAME)).unwrap();
        let before = git(&sandbox, &repo, &["status", "--porcelain"]);
        let config = accepted(&repo);
        let args = if file == "accepted" { &["fix", "--config", &config, "."][..] } else { &["fix", "."] };
        let said = saw(&sandbox, &repo, args, None).said();
        assert!(said.contains("your checkout is clean") && !said.contains("staged changes"), "{file}: {said}");
        assert_eq!(git(&sandbox, &repo, &["status", "--porcelain"]), before, "{file}: {said}");
    }
}

#[test]
fn a_staged_link_in_a_folder_whose_name_is_not_text_leaves_your_staged_changes() {
    let (sandbox, repo) = sandboxed("fix-new-link-in-a-folder-that-is-not-text");
    written(&repo, FILE, &payload_tasks());
    committed(&sandbox, &repo);
    let folder = repo.join(OsStr::from_bytes(b"p\xff"));
    if fs::create_dir_all(folder.join(".vscode")).is_err() {
        return;
    }
    std::os::unix::fs::symlink("../../tools/t.json", folder.join(NAME)).unwrap();
    git(&sandbox, &repo, &["add", "-A"]);
    fs::remove_dir_all(&folder).unwrap();
    fs::remove_file(repo.join(FILE)).unwrap();
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(said.contains("took 1 confirmed file(s) out of your staged changes"), "{said}");
    assert_eq!(git(&sandbox, &repo, &["diff", "--cached", "--name-only"]), "", "{said}");
}

#[test]
fn a_link_the_operator_accepts_keeps_the_staged_link_it_shares_with_another() {
    let (sandbox, repo) = sandboxed("fix-new-link-shared");
    written(&repo, FILE, &payload_tasks());
    committed(&sandbox, &repo);
    linked(&repo, FILE, "middle");
    linked(&repo, "../../middle", "a/.vscode/tasks.json");
    linked(&repo, "../../middle", "b/.vscode/tasks.json");
    git(&sandbox, &repo, &["add", "-A"]);
    for gone in ["a/.vscode/tasks.json", "b/.vscode/tasks.json", "middle", FILE] {
        fs::remove_file(repo.join(gone)).unwrap();
    }
    let config = accepted_at(&repo, "a/.vscode/tasks.json");
    let said = saw(&sandbox, &repo, &["fix", "--config", &config, "."], None).said();
    assert!(said.contains("took 1 confirmed file(s) out of your staged changes"), "{said}");
    assert_eq!(git(&sandbox, &repo, &["diff", "--cached", "--name-only"]), "a/.vscode/tasks.json\nmiddle", "{said}");
}

#[test]
fn staged_changes_that_open_an_infected_file_with_no_new_link_are_not_called_clean() {
    let (sandbox, repo) = sandboxed("fix-staged-way-cleared");
    written(&repo, "gate", "1\n");
    written(&repo, FILE, &payload_tasks());
    linked(&repo, "../gate/../tools/t.json", NAME);
    committed(&sandbox, &repo);
    git(&sandbox, &repo, &["rm", "-q", "gate"]);
    fs::remove_file(repo.join(NAME)).unwrap();
    fs::remove_file(repo.join(FILE)).unwrap();
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(said.contains(STILL_OPENED) && said.contains("your checkout is not clean"), "{said}");
}

#[test]
fn a_link_put_back_onto_another_staged_payload_is_told_and_the_next_run_takes_that_one_out() {
    let (sandbox, repo) = sandboxed("fix-put-back-link");
    written(&repo, "tools/c.json", "{}\n");
    written(&repo, FILE, &payload_tasks());
    linked(&repo, "../tools/c.json", NAME);
    committed(&sandbox, &repo);
    written(&repo, "tools/c.json", &payload_tasks().replace("2.0.0", "2.0.1"));
    fs::remove_file(repo.join(NAME)).unwrap();
    linked(&repo, "../tools/t.json", NAME);
    git(&sandbox, &repo, &["add", "-A"]);
    git(&sandbox, &repo, &["restore", "--source=HEAD", "--worktree", "."]);
    fs::remove_file(repo.join(FILE)).unwrap();
    let first = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(first.contains("your staged changes open an infected file") && first.contains("your checkout is not clean"), "{first}");
    let second = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(!second.contains("your staged changes open an infected file"), "{second}");
    assert_eq!(git(&sandbox, &repo, &["diff", "--cached", "--name-only"]), "", "{second}");
}

#[test]
fn a_staged_link_to_a_harmless_or_accepted_file_changes_nothing() {
    for file in ["harmless", "accepted"] {
        let (sandbox, repo) = staged_behind_a_link(&format!("fix-staged-link-{file}"), NAME, FILE, "../tools/t.json");
        if file == "harmless" {
            written(&repo, FILE, "{}\n");
            git(&sandbox, &repo, &["add", "-A"]);
        }
        fs::remove_file(repo.join(NAME)).unwrap();
        let before = git(&sandbox, &repo, &["status", "--porcelain"]);
        let config = accepted(&repo);
        let args = if file == "accepted" { &["fix", "--config", &config, "."][..] } else { &["fix", "."] };
        let said = saw(&sandbox, &repo, args, None).said();
        assert!(said.contains("your checkout is clean") && !said.contains("staged changes"), "{file}: {said}");
        assert_eq!(git(&sandbox, &repo, &["status", "--porcelain"]), before, "{file}: {said}");
    }
}

#[test]
fn a_link_to_a_file_the_allowlist_accepts_stays() {
    let (sandbox, repo) = sandboxed("fix-linked-file-accepted");
    written(&repo, FILE, &payload_tasks());
    linked(&repo, "../tools/t.json", NAME);
    committed(&sandbox, &repo);
    let said = saw(&sandbox, &repo, &["fix", "--config", &accepted(&repo), "."], None).said();
    assert!(repo.join(NAME).is_symlink() && repo.join(FILE).exists(), "{said}");
    assert!(said.contains("left, because your allowlist accepts it: tools/t.json (opened as .vscode/tasks.json)"), "{said}");
    assert_eq!(git(&sandbox, &repo, &["status", "--porcelain"]), "", "{said}");
}

#[test]
fn a_link_that_led_to_a_clean_file_names_none() {
    let (sandbox, repo) = sandboxed("fix-linked-file-clean");
    written(&repo, ".vscode/tasks.json", &payload_tasks());
    written(&repo, "tools/clean.json", "{}\n");
    linked(&repo, "../tools/clean.json", ".vscode/launch.json");
    committed(&sandbox, &repo);
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(!said.contains("read this file") && repo.join(".vscode/launch.json").is_symlink(), "{said}");
}

#[test]
fn a_file_left_behind_a_link_is_named_in_text_and_in_json() {
    for (at, args) in [&["fix", "."][..], &["fix", "--json", "."]].into_iter().enumerate() {
        let (sandbox, repo) = sandboxed(&format!("fix-linked-file-named-{at}"));
        written(&repo, ".gitignore", "tools/\n");
        written(&repo, FILE, &payload_tasks());
        linked(&repo, "../tools/t.json", NAME);
        committed(&sandbox, &repo);
        let said = saw(&sandbox, &repo, args, None).said();
        assert!(said.contains(repo.join(FILE).to_str().unwrap()), "{args:?}: {said}");
    }
}

#[test]
fn editor_settings_behind_a_link_under_another_name_are_repaired_beside_a_confirmed_task() {
    let (sandbox, repo) = sandboxed("fix-linked-settings");
    let line = ["\"task.allow", "AutomaticTasks\": \"on\""].concat();
    written(&repo, "config/vs.json", &format!("{{\n  \"editor.tabSize\": 2,\n  {line}\n}}\n"));
    linked(&repo, "../config/vs.json", ".vscode/settings.json");
    written(&repo, NAME, &payload_tasks());
    committed(&sandbox, &repo);
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(said.contains("changed behind a link: config/vs.json (opened as .vscode/settings.json)") && repo.join(".vscode/settings.json").is_symlink(), "{said}");
    for left in [fs::read_to_string(repo.join("config/vs.json")).unwrap(), git(&sandbox, &repo, &["show", "security/auto-clean-main:config/vs.json"])] {
        assert!(left.contains("editor.tabSize") && !left.contains(&line), "{left}");
    }
    assert_eq!(git(&sandbox, &repo, &["diff", "--name-status", "main", "security/auto-clean-main"]), format!("D\t{NAME}\nM\tconfig/vs.json"));
}
