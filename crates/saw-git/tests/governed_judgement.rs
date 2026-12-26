//! Tests for what saw reads to judge a replayed command: the refusal before it runs, the names a
//! Windows folder can hold, the files copied out as written, and what runs on arrival.

use std::fs;
use std::path::PathBuf;

use saw_git::governed::refusal::{READS_STANDARD_INPUT, RUNS_OTHER_COMMANDS, WRITES_ELSEWHERE, refusal};
use saw_git::governed::replay::{MERGE_OPTIONS_SET, NOT_REPLAYED};
use saw_git::governed::runs_from_the_folder::{Landing, run_on_arrival};
use saw_git::governed::written::{copy_out_as_written, windows_can_hold};
use saw_git::governed::{FileChange, ReplayedCommand};
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

mod support;

fn command(sub: &str, rest: &[&str], settings: &[(&str, &str)]) -> ReplayedCommand {
    let mut replayed = ReplayedCommand { sub: sub.into(), rest: rest.iter().map(|word| word.to_string()).collect(), ..ReplayedCommand::default() };
    replayed.typed.settings = settings.iter().map(|(key, value)| (key.to_string(), Some(value.to_string()))).collect();
    replayed
}

#[test]
fn a_command_that_runs_a_program_or_reads_what_is_typed_is_refused_before_it_runs() {
    assert_eq!(refusal(&command("fetch", &["--upload-pack=/bin/true"], &[])).as_deref(), Some(RUNS_OTHER_COMMANDS));
    assert_eq!(refusal(&command("rebase", &["-x", "true", "main"], &[])).as_deref(), Some(RUNS_OTHER_COMMANDS));
    assert_eq!(refusal(&command("merge", &["-s", "custom", "main"], &[])).as_deref(), Some(RUNS_OTHER_COMMANDS));
    assert_eq!(refusal(&command("merge", &["main"], &[("core.sshCommand", "/usr/bin/ssh")])).as_deref(), Some(RUNS_OTHER_COMMANDS));
    assert_eq!(refusal(&command("merge", &["main"], &[("branch.main.mergeOptions", "--no-ff")])).as_deref(), Some(MERGE_OPTIONS_SET));
    assert_eq!(refusal(&command("apply", &[], &[])).as_deref(), Some(READS_STANDARD_INPUT));
    assert_eq!(refusal(&command("read-tree", &["--index-out=x", "HEAD"], &[])).as_deref(), Some(WRITES_ELSEWHERE));
    assert_eq!(refusal(&command("am", &[], &[])).as_deref(), Some(NOT_REPLAYED));
    assert_eq!(refusal(&command("merge", &["--ff-only", "main"], &[("submodule.recurse", "true")])), None);
}

#[test]
fn a_windows_folder_holds_no_reserved_or_git_name() {
    for refused in ["aux.txt", "con", "a/nul.js", "com1", "lpt\u{b9}.c", "x.", "x ", "a:b", ".git/x", "GIT~1/y", "a//b"] {
        assert!(!windows_can_hold(refused.as_bytes()), "{refused}");
    }
    for held in ["auxiliary.txt", "com10", "a/b.c", ".github/x"] {
        assert!(windows_can_hold(held.as_bytes()), "{held}");
    }
}

#[test]
fn files_are_copied_as_written_and_a_hook_manager_file_runs_on_arrival() {
    let isolated = Isolated::new("governed-judgement").unwrap();
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
    let repo = isolated.folder("repo").unwrap();
    let run = |args: &[&str]| support::fixture_git(&git.inherited, &repo, args, &[]);
    run(&["init", "-q", "-b", "main"]);
    fs::create_dir_all(repo.join(".husky")).unwrap();
    fs::write(repo.join(".husky/pre-commit"), "npm test\n").unwrap();
    fs::write(repo.join("a.txt"), "one\n").unwrap();
    run(&["add", "-A"]);
    run(&["commit", "-q", "-m", "first"]);
    let commit = run(&["rev-parse", "HEAD"]);
    let names: Vec<Vec<u8>> = vec![b"a.txt".to_vec(), b".husky/pre-commit".to_vec()];
    let objects: PathBuf = repo.join(".git/objects");
    let copies = copy_out_as_written(&git, isolated.sandbox().scratch(), &repo, &repo, &objects, commit.trim(), &names, "copies", &[]);
    assert!(copies.not_copied.is_empty(), "{:?}", copies.not_copied);
    let (folder, held) = &copies.folders[0];
    assert_eq!(held.len(), 2);
    assert_eq!(fs::read(folder.join("a.txt")).unwrap(), b"one\n");
    assert_eq!(copies.digests.len(), 2);
    let changed = vec![".husky/pre-commit".to_string(), "a.txt".to_string()];
    let none = |_: &str| None;
    let changes: Vec<FileChange> = changed.iter().map(|path| FileChange { path: path.clone().into_bytes(), mode: "100644".into(), blob: String::new() }).collect();
    let landing = Landing::of(&git, &repo, &repo, &changes).unwrap();
    let runs = run_on_arrival(&git, &repo, &landing, &changed, &none, &|rel: &str| fs::read(repo.join(rel)).ok()).unwrap();
    assert_eq!(runs, vec![".husky/pre-commit".to_string()]);
}
