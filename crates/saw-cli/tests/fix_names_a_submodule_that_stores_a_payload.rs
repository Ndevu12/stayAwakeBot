//! Tests that a fix names each submodule the default branch records with a payload, and calls the branch clean only without one.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::real_git;
use support::linked_tool_folder::{CLEAN_TASKS, committed, linked, payload_tasks, written};
use support::payload_repository::{git, ran, repository, saw};

const TASKS: &str = ".vscode/tasks.json";

/// Make a repository whose operator has a name for commits, with another inside it that it records.
fn recording(name: &str, at: &str, files: &[(&str, &str)]) -> (Isolated, PathBuf) {
    let sandbox = Isolated::new(name).unwrap();
    let repo = repository(&sandbox);
    made_inside(&sandbox, &repo, at, files);
    committed(&sandbox, &repo);
    (sandbox, repo)
}

/// Make a repository with files at a path inside another.
fn made_inside(sandbox: &Isolated, outer: &Path, at: &str, files: &[(&str, &str)]) {
    let inner = outer.join(at);
    written(&inner, "readme.md", "a library\n");
    git(sandbox, &inner, &["init", "-q", "-b", "main"]);
    files.iter().for_each(|(name, text)| written(&inner, name, text));
    committed(sandbox, &inner);
    for folder in [outer, &inner] {
        git(sandbox, folder, &["config", "user.name", "Operator"]);
        git(sandbox, folder, &["config", "user.email", "operator@example.invalid"]);
    }
}

fn fixed(sandbox: &Isolated, repo: &Path) -> String {
    saw(sandbox, repo, &["fix", "."], None).said()
}

/// Check that a fix names a submodule with its files and the command that repairs it, and makes no claim that `main` is free of them.
fn assert_named(said: &str, repo: &Path, submodule: &str, files: &str) {
    let folder = repo.canonicalize().unwrap().join(submodule);
    assert_entry(said, submodule, &format!("stores {files}. Run `saw fix --path {}`, then record its repaired commit in 'main'.", folder.display()));
}

/// Check that a fix names a submodule with files a fix run in it leaves there.
fn assert_left_to_the_operator(said: &str, submodule: &str, files: &str) {
    assert_entry(said, submodule, &format!("stores {files}. Read it, take it out of the submodule when nothing there needs it, then record that commit in 'main'."));
}

fn assert_entry(said: &str, submodule: &str, rest: &str) {
    assert!(said.contains(&format!("• {submodule}  (in-a-submodule)\n        'main' records this submodule at a commit that {rest}")), "{said}");
    assert_not_called_clean(said);
}

fn assert_not_called_clean(said: &str) {
    for claim in ["'main' is clean", "'main' already clean", "'main' has no confirmed finding"] {
        assert!(!said.contains(claim), "{claim}: {said}");
    }
}

#[test]
fn a_payload_a_submodule_stores_is_named_each_time_until_its_repaired_commit_is_recorded() {
    let (sandbox, repo) = recording("fix-submodule", "sub", &[(TASKS, &payload_tasks())]);
    let recorded = git(&sandbox, &repo, &["rev-parse", "HEAD:sub"]);
    assert_named(&fixed(&sandbox, &repo), &repo, "sub", "sub/.vscode/tasks.json");
    assert_named(&fixed(&sandbox, &repo), &repo, "sub", "sub/.vscode/tasks.json");
    assert_eq!(git(&sandbox, &repo, &["rev-parse", "HEAD:sub"]), recorded);
    committed(&sandbox, &repo.join("sub"));
    committed(&sandbox, &repo);
    let said = fixed(&sandbox, &repo);
    assert!(said.contains("'main' already clean"), "{said}");
}

#[test]
fn a_payload_only_a_link_of_the_default_branch_opens_in_a_submodule_is_named() {
    for (at, (link, target, file)) in [(".vscode", "sub/kept", "kept/tasks.json"), (TASKS, "../sub/t.json", "t.json")].into_iter().enumerate() {
        let (sandbox, repo) = recording(&format!("fix-submodule-link-{at}"), "sub", &[(file, &payload_tasks())]);
        linked(&repo, target, link);
        committed(&sandbox, &repo);
        assert_left_to_the_operator(&fixed(&sandbox, &repo), "sub", &format!("sub/{file}, which a tool opens as {TASKS}"));
    }
}

#[test]
fn a_payload_a_link_of_the_submodule_opens_is_named_with_the_command_that_repairs_it() {
    let (sandbox, repo) = recording("fix-submodule-own-link", "sub", &[("kept/tasks.json", &payload_tasks())]);
    linked(&repo.join("sub"), "kept", ".vscode");
    committed(&sandbox, &repo.join("sub"));
    committed(&sandbox, &repo);
    assert_named(&fixed(&sandbox, &repo), &repo, "sub", "sub/.vscode/tasks.json");
}

#[test]
fn a_payload_in_a_submodule_that_is_the_folder_of_a_tool_is_named() {
    let (sandbox, repo) = recording("fix-submodule-tool-folder", ".vscode", &[("tasks.json", &payload_tasks())]);
    assert_left_to_the_operator(&fixed(&sandbox, &repo), ".vscode", TASKS);
}

#[test]
fn a_submodule_whose_path_leaves_the_checkout_is_written_nowhere() {
    let (sandbox, repo) = recording("fix-submodule-outside", "sub", &[("own.txt", "from the submodule\n")]);
    let (outside, commit) = (repo.with_file_name("outside"), git(&sandbox, &repo, &["rev-parse", "HEAD:sub"]));
    let stored = |args: &[&str], text: &str| {
        let done = ran(&sandbox, &real_git(&sandbox), args, &repo, Some(text.as_bytes()));
        assert!(done.success(), "{}", done.said());
        String::from_utf8(done.stdout).unwrap().trim().to_string()
    };
    fs::create_dir(&outside).unwrap();
    fs::rename(repo.join("sub"), outside.join("x")).unwrap();
    fs::write(outside.join("x/own.txt"), "the operator's\n").unwrap();
    linked(&repo, outside.to_str().unwrap(), "a");
    let link = stored(&["hash-object", "-w", "--stdin"], outside.to_str().unwrap());
    let within = stored(&["mktree", "--missing"], &format!("160000 commit {commit}\tx\n"));
    for (tree, place) in [(format!("120000 blob {link}\ta\n040000 tree {within}\ta\n"), "a/x"), (format!("040000 tree {within}\t..\n"), "../x")] {
        let made = git(&sandbox, &repo, &["commit-tree", "-m", "made to mislead", &stored(&["mktree", "--missing"], &tree)]);
        git(&sandbox, &repo, &["update-ref", "refs/heads/main", &made]);
        let said = fixed(&sandbox, &repo);
        assert_eq!(fs::read_to_string(outside.join("x/own.txt")).unwrap(), "the operator's\n", "{said}");
        assert!(said.contains(&format!("made with `git clone --recurse-submodules`: {place}")), "{said}");
    }
}

#[test]
fn the_innermost_submodule_is_the_one_named() {
    let (sandbox, repo) = recording("fix-submodule-inner", "sub", &[(TASKS, CLEAN_TASKS)]);
    made_inside(&sandbox, &repo.join("sub"), "deep", &[(TASKS, &payload_tasks())]);
    committed(&sandbox, &repo.join("sub"));
    committed(&sandbox, &repo);
    assert_named(&fixed(&sandbox, &repo), &repo, "sub/deep", "sub/deep/.vscode/tasks.json");
}

#[test]
fn a_clean_submodule_brings_no_word_and_one_that_is_not_here_is_named_to_fix() {
    let (sandbox, repo) = recording("fix-submodule-clean", "sub", &[(TASKS, CLEAN_TASKS)]);
    let said = fixed(&sandbox, &repo);
    assert!(said.contains("'main' already clean — nothing to fix") && !said.contains("submodule(s)"), "{said}");
    fs::remove_dir_all(repo.join("sub")).unwrap();
    fs::create_dir(repo.join("sub")).unwrap();
    let said = fixed(&sandbox, &repo);
    assert!(said.contains("'main' already clean — nothing to fix. To fix its submodule(s) too, run `git submodule update --init --recursive`, then `saw fix` again: sub"), "{said}");
}

#[test]
fn a_payload_of_the_repository_itself_is_fixed_beside_the_one_named() {
    let (sandbox, repo) = recording("fix-submodule-beside", "sub", &[(TASKS, &payload_tasks())]);
    written(&repo, TASKS, &payload_tasks());
    committed(&sandbox, &repo);
    let said = fixed(&sandbox, &repo);
    assert_named(&said, &repo, "sub", "sub/.vscode/tasks.json");
    let changed = git(&sandbox, &repo, &["diff", "--name-status", "main", "security/auto-clean-main"]);
    assert_eq!(changed, "D\t.vscode/tasks.json", "{said}");
}

#[test]
fn a_file_of_the_default_branch_that_a_submodule_makes_a_payload_is_named() {
    let task = payload_tasks().replace(&["node ./public/fonts/fa-solid-", "400.woff2"].concat(), "npm run prepare-it");
    let package = ["{\"name\": \"x\", \"version\": \"1.0.0\", \"scripts\": {\"prepare-it\": \"node ./public/fonts/fa-solid-", "400.woff2\"}}\n"].concat();
    assert!(task.contains("npm run prepare-it"), "{task}");
    for (at, (inside, file, text)) in [(None, "e/x.json", payload_tasks()), (Some((TASKS, task.as_str())), "package.json", package)].into_iter().enumerate() {
        let (sandbox, repo) = recording(&format!("fix-submodule-of-main-{at}"), "sub", &inside.into_iter().collect::<Vec<_>>());
        if inside.is_none() {
            linked(&repo.join("sub"), "../../e/x.json", TASKS);
            committed(&sandbox, &repo.join("sub"));
        }
        written(&repo, file, &text);
        committed(&sandbox, &repo);
        for _ in 0..2 {
            let said = fixed(&sandbox, &repo);
            assert!(said.contains(&format!("• {file}  (with-a-submodule)\n        'main' stores this file, and what a submodule of 'main' stores makes a tool run it.")), "{said}");
            assert_eq!(said.matches(&format!("• {file}  (")).count(), 1, "{said}");
            assert_not_called_clean(&said);
        }
    }
}

#[test]
fn a_folder_the_operator_leaves_out_brings_no_entry() {
    let kept = format!("kept/{TASKS}");
    for (at, inside, of_main) in [("sub", kept.as_str(), None), ("kept", TASKS, None), ("sub", "a.js", Some(kept.as_str()))] {
        let text = if of_main.is_none() { payload_tasks() } else { "1\n".to_string() };
        let (sandbox, repo) = recording(&format!("fix-submodule-left-out-{at}-{}", inside.len()), at, &[(inside, &text)]);
        if let Some(file) = of_main {
            written(&repo, file, &payload_tasks());
            committed(&sandbox, &repo);
        }
        let settings = sandbox.file("saw.yml", b"allowlist: []\nsettings:\n  exclude_dirs: [kept, .git]\n").unwrap();
        let said = saw(&sandbox, &repo, &["fix", ".", "--config", settings.to_str().unwrap()], None).said();
        assert!(["'main' has no confirmed finding in the folders scanned", "'main' is clean"].iter().any(|clean| said.contains(clean)), "{said}");
        assert!(!said.contains("-a-submodule)"), "{said}");
    }
}

#[test]
fn a_payload_beside_a_clean_file_of_the_same_name_in_other_letters_is_named() {
    for (payload, clean) in [(".VSCODE/tasks.json", TASKS), (TASKS, ".VSCODE/tasks.json")] {
        let (sandbox, repo) = recording(&format!("fix-submodule-two-spellings-{}", payload.starts_with(".V")), "sub", &[]);
        let sub = repo.join("sub");
        for (name, text) in [(payload, payload_tasks()), (clean, CLEAN_TASKS.to_string())] {
            let content = sandbox.file("content", text.as_bytes()).unwrap();
            let object = git(&sandbox, &sub, &["hash-object", "-w", "--no-filters", content.to_str().unwrap()]);
            git(&sandbox, &sub, &["-c", "core.ignorecase=false", "update-index", "--add", "--cacheinfo", &format!("100644,{object},{name}")]);
        }
        git(&sandbox, &sub, &["commit", "-q", "-m", "two spellings"]);
        git(&sandbox, &sub, &["reset", "-q", "--hard"]);
        committed(&sandbox, &repo);
        let said = fixed(&sandbox, &repo);
        assert_named(&said, &repo, "sub", &format!("sub/{payload}"));
    }
}

#[test]
fn a_submodule_only_the_default_branch_records_is_judged_in_a_new_clone() {
    let (sandbox, repo) = recording("fix-submodule-elsewhere", "sub", &[(TASKS, CLEAN_TASKS)]);
    git(&sandbox, &repo, &["checkout", "-q", "-b", "work", "main~1"]);
    fs::remove_dir_all(repo.join("sub")).unwrap();
    let said = fixed(&sandbox, &repo);
    assert!(said.contains("To fix its submodule(s) too, run `saw fix` in a new clone of 'main' made with `git clone --recurse-submodules`: sub"), "{said}");
}
