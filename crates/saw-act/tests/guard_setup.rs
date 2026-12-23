//! A planned gate is written into the working tree, or committed on its own branch, pushed and opened as one
//! pull request, against a GitHub stand-in on the loopback and bare repositories an ssh stand-in serves.
#![cfg(unix)]

#[path = "../../saw-git/tests/support/mod.rs"]
mod fixtures;
#[path = "../../saw-platform/tests/support/loopback_github.rs"]
mod loopback_github;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use loopback_github::LoopbackGithub;
use saw_act::guard_setup::{Proposing, propose_workflow, write_workflow};
use saw_git::{Folders, Git};
use saw_model::fix_report::submit_result::SubmitKind;
use saw_model::gate::{SETUP_BRANCH, SetupAction, SetupPlan, SetupProposal, SetupResult, WorkflowChange};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

const GATE_FILE: &str = ".github/workflows/saw-guard.yml";
const SECOND_FILE: &str = ".github/workflows/weekly.yml";
const OPENED: &str = r#"{"number": 7, "html_url": "https://github.com/acme/app/pull/7"}"#;

/// Git whose GitHub addresses an ssh stand-in serves from `served`, HTTPS ones refused when asked.
fn git_in(isolated: &Isolated, https_refused: bool) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    let stand_in = isolated.folder("bin").unwrap().join("ssh-stand-in");
    let served = isolated.folder("served").unwrap();
    let refusal = if https_refused { "case \"$*\" in *over-https*) echo 'fatal: Authentication failed' >&2; exit 1;; esac\n" } else { "" };
    fs::write(&stand_in, format!("#!/bin/sh\n{refusal}for last; do :; done\neval \"set -- $last\"\nexec git \"${{1#git-}}\" \"{}/${{2#/}}\"\n", served.display())).unwrap();
    fs::set_permissions(&stand_in, fs::Permissions::from_mode(0o755)).unwrap();
    let settings = isolated.folder("operator").unwrap().join("gitconfig");
    fs::write(&settings, "[url \"ssh://over-https/\"]\n\tinsteadOf = https://github.com/\n\tinsteadOf = https://x-access-token@github.com/\n[url \"ssh://over-ssh/\"]\n\tinsteadOf = git@github.com:\n").unwrap();
    let mut env: BTreeMap<OsString, OsString> = isolated.sandbox().env().os_variables().clone();
    env.insert("GIT_SSH_COMMAND".into(), stand_in.into_os_string());
    env.insert("GIT_CONFIG_GLOBAL".into(), settings.into_os_string());
    Git::new(folders, env)
}

fn run(git: &Git, repo: &Path, args: &[&str]) -> String {
    fixtures::fixture_git(&git.inherited, repo, args, &[]).trim().to_string()
}

/// A repository with one commit on main, and the bare copy GitHub serves as `acme/app`.
fn app(isolated: &Isolated, git: &Git) -> (PathBuf, PathBuf) {
    let repo = isolated.folder("app").unwrap();
    run(git, &repo, &["init", "-q", "-b", "main"]);
    for (key, value) in [("user.name", "T"), ("user.email", "t@t.test"), ("commit.gpgsign", "false")] {
        run(git, &repo, &["config", key, value]);
    }
    fs::write(repo.join("README.md"), "hello\n").unwrap();
    run(git, &repo, &["add", "-A"]);
    run(git, &repo, &["commit", "-q", "-m", "first"]);
    let served = isolated.folder("served/acme").unwrap().join("app.git");
    run(git, &repo, &["clone", "-q", "--bare", ".", &served.display().to_string()]);
    (repo, served)
}

fn plan() -> SetupPlan {
    plan_writing(&[GATE_FILE])
}

/// A plan that writes the same text at each path.
fn plan_writing(paths: &[&str]) -> SetupPlan {
    let changes = paths.iter().map(|path| WorkflowChange::whole(SurrogateText::from(*path), "name: gate\n".into())).collect();
    SetupPlan { changes, pinned_to: Some("a".repeat(40)), ..SetupPlan::of(SetupAction::Create, SurrogateText::from(GATE_FILE)) }
}

/// Propose the plan of one workflow. Gives what came of it and the requests sent.
fn proposed(isolated: &Isolated, git: &Git, repo: &Path, answers: &[(u16, &str)]) -> (SetupResult, Vec<String>) {
    proposed_plan(isolated, git, repo, plan(), answers)
}

/// Propose a plan against a GitHub that gives these answers. Gives what came of it and the requests sent.
fn proposed_plan(isolated: &Isolated, git: &Git, repo: &Path, plan: SetupPlan, answers: &[(u16, &str)]) -> (SetupResult, Vec<String>) {
    let github = LoopbackGithub::start(answers.iter().map(|(status, body)| (*status, body.to_string())).collect()).unwrap();
    let fetch = |request: &Request| -> Result<Response, NetworkError> { github.fetch(request) };
    let patches_dir = isolated.root().join("patches");
    let with = Proposing { git, scratch: isolated.sandbox().scratch(), fetch: &fetch, token: "fake-token-for-tests", patches_dir: &patches_dir, show: &|_, work| work() };
    let words = SetupProposal { title: "the title".into(), body: "the body".into(), commit_message: "add the gate\n\nwhy".into() };
    let result = propose_workflow(&with, repo, "acme/app", ("main", "main"), plan, &words);
    let sent = github.received().iter().map(|request| format!("{} {}", request.method, request.path)).collect();
    (result, sent)
}

#[test]
fn the_workflow_is_written_below_the_repository_and_never_through_a_link() {
    let isolated = Isolated::new("guard-setup-written").unwrap();
    let git = git_in(&isolated, false);
    let repo = isolated.folder("app").unwrap();
    assert!(write_workflow(&git, &repo, plan()).wrote);
    assert_eq!(fs::read_to_string(repo.join(GATE_FILE)).unwrap(), "name: gate\n");
    fs::remove_file(repo.join(GATE_FILE)).unwrap();
    fs::write(repo.join("kept.yml"), "kept\n").unwrap();
    symlink("../../kept.yml", repo.join(GATE_FILE)).unwrap();
    let refused = write_workflow(&git, &repo, plan());
    assert!(!refused.wrote && refused.error.unwrap().with_surrogates_replaced().ends_with("it is a symlink or escapes the repo"));
    assert_eq!(fs::read_to_string(repo.join("kept.yml")).unwrap(), "kept\n");
}

#[test]
fn the_pull_request_carries_one_commit_holding_only_the_workflow() {
    for https_refused in [false, true] {
        let isolated = Isolated::new("guard-setup-proposed").unwrap();
        let git = git_in(&isolated, https_refused);
        let (repo, served) = app(&isolated, &git);
        fs::write(repo.join("uncommitted.txt"), "mine\n").unwrap();
        let (result, sent) = proposed(&isolated, &git, &repo, &[(200, "[]"), (201, OPENED)]);
        assert_eq!(result.submit.map(|submit| (submit.kind, submit.number)), Some((SubmitKind::PullRequest, Some(7))), "{:?}", result.error);
        assert_eq!(sent, [format!("GET /repos/acme/app/pulls?state=open&head=acme:{SETUP_BRANCH}"), "POST /repos/acme/app/pulls".into()]);
        assert_eq!(run(&git, &served, &["diff", "--name-status", "main", SETUP_BRANCH]), format!("A\t{GATE_FILE}"));
        assert_eq!(run(&git, &served, &["rev-list", "--count", &format!("main..{SETUP_BRANCH}")]), "1");
        assert_eq!(run(&git, &repo, &["status", "--porcelain"]), "?? uncommitted.txt");
        assert_eq!(run(&git, &repo, &["symbolic-ref", "HEAD"]), "refs/heads/main");
    }
}

#[test]
fn several_workflows_land_in_one_commit_and_none_is_written_when_one_place_is_unsafe() {
    let isolated = Isolated::new("guard-setup-several").unwrap();
    let git = git_in(&isolated, false);
    let (repo, served) = app(&isolated, &git);
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    fs::write(repo.join(SECOND_FILE), "name: earlier\n").unwrap();
    fs::set_permissions(repo.join(SECOND_FILE), fs::Permissions::from_mode(0o755)).unwrap();
    run(&git, &repo, &["add", "-A"]);
    run(&git, &repo, &["commit", "-q", "-m", "a weekly run"]);
    let both = || plan_writing(&[GATE_FILE, SECOND_FILE]);
    let (result, _) = proposed_plan(&isolated, &git, &repo, both(), &[(200, "[]"), (201, OPENED)]);
    assert!(result.error.is_none() && result.submit.is_some(), "{:?}", result.error);
    assert_eq!(run(&git, &served, &["diff", "--summary", "--name-status", "main~0", SETUP_BRANCH, "--"]).lines().count(), 2);
    assert_eq!(run(&git, &repo, &["rev-list", "--count", &format!("main..{SETUP_BRANCH}")]), "1");
    assert!(run(&git, &repo, &["ls-tree", SETUP_BRANCH, SECOND_FILE]).starts_with("100755 blob"));
    fs::remove_file(repo.join(SECOND_FILE)).unwrap();
    symlink("../../README.md", repo.join(SECOND_FILE)).unwrap();
    let refused = write_workflow(&git, &repo, both());
    assert!(!refused.wrote && refused.error.unwrap().with_surrogates_replaced().starts_with(&format!("refusing to write {SECOND_FILE}")));
    assert!(!repo.join(GATE_FILE).exists());
}

#[test]
fn a_linked_or_foreign_folder_on_the_way_to_a_workflow_is_refused() {
    let isolated = Isolated::new("guard-setup-linked").unwrap();
    let git = git_in(&isolated, false);
    let (repo, served) = app(&isolated, &git);
    let local = |repo: &Path| write_workflow(&git, repo, plan()).error.map(|why| why.with_surrogates_replaced());
    let link = Some(format!("refusing to write {GATE_FILE} — it is a symlink or escapes the repo"));
    for (at, to) in [(".github", "ci/github"), (".github/workflows", "../ci/github")] {
        fs::create_dir_all(repo.join("ci/github")).unwrap();
        fs::write(repo.join("ci/github/README.md"), "kept\n").unwrap();
        fs::create_dir_all(repo.join(at).parent().unwrap()).unwrap();
        symlink(to, repo.join(at)).unwrap();
        run(&git, &repo, &["add", "-A"]);
        run(&git, &repo, &["commit", "-q", "-m", at]);
        assert_eq!(local(&repo), link, "{at}");
        assert_eq!(proposed(&isolated, &git, &repo, &[]).0.error.map(|why| why.with_surrogates_replaced()), link, "{at}");
        assert_eq!(fs::read_dir(repo.join("ci/github")).unwrap().count(), 1, "{at}");
        fs::remove_file(repo.join(at)).unwrap();
    }
    fs::create_dir_all(repo.join(".github/.git")).unwrap();
    assert_eq!(local(&repo), Some(format!("refusing to write {GATE_FILE} — it lies in a repository of its own; run this there")));
    fs::remove_dir(repo.join(".github/.git")).unwrap();
    fs::create_dir_all(repo.join(GATE_FILE)).unwrap();
    assert_eq!(local(&repo), Some(format!("refusing to write {GATE_FILE} — something that is not a file is there; move it away, then run this again")));
    assert_eq!(run(&git, &served, &["branch", "--list", SETUP_BRANCH]), "");
}

#[test]
fn a_submodule_with_an_empty_folder_is_neither_written_into_nor_taken_out() {
    for at in [".github", ".github/workflows"] {
        let isolated = Isolated::new("guard-setup-submodule").unwrap();
        let git = git_in(&isolated, false);
        let (repo, served) = app(&isolated, &git);
        let head = run(&git, &repo, &["rev-parse", "HEAD"]);
        run(&git, &repo, &["update-index", "--add", "--cacheinfo", &format!("160000,{head},{at}")]);
        run(&git, &repo, &["commit", "-q", "-m", "a submodule"]);
        fs::create_dir_all(repo.join(at)).unwrap();
        let refused = Some(format!("refusing to write {GATE_FILE} — it lies in a repository of its own; run this there"));
        for result in [write_workflow(&git, &repo, plan()), proposed(&isolated, &git, &repo, &[]).0] {
            assert_eq!(result.error.map(|why| why.with_surrogates_replaced()), refused, "{at}");
        }
        assert_eq!(fs::read_dir(repo.join(at)).unwrap().count(), 0, "{at}");
        assert_eq!(run(&git, &served, &["branch", "--list", SETUP_BRANCH]), "", "{at}");
    }
}

#[test]
fn a_workflow_is_replaced_in_one_step_and_a_file_linked_to_it_outside_is_not_changed() {
    let isolated = Isolated::new("guard-setup-one-step").unwrap();
    let git = git_in(&isolated, false);
    let (repo, _) = app(&isolated, &git);
    let outside = isolated.folder("outside").unwrap().join("shared.yml");
    fs::write(&outside, "name: shared\n").unwrap();
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o640)).unwrap();
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    fs::hard_link(&outside, repo.join(GATE_FILE)).unwrap();
    assert!(write_workflow(&git, &repo, plan()).wrote);
    assert_eq!((fs::read_to_string(&outside).unwrap(), fs::read_to_string(repo.join(GATE_FILE)).unwrap()), ("name: shared\n".into(), "name: gate\n".into()));
    assert_eq!(fs::metadata(repo.join(GATE_FILE)).unwrap().permissions().mode() & 0o777, 0o640);
    assert_eq!(fs::read_dir(repo.join(".github/workflows")).unwrap().count(), 1);
}

#[test]
fn a_workflow_that_could_not_be_written_is_told_with_those_written_before_it() {
    let isolated = Isolated::new("guard-setup-part").unwrap();
    let git = git_in(&isolated, false);
    let repo = isolated.folder("app").unwrap();
    let unwritable = format!(".github/workflows/{}.yml", "a".repeat(300));
    let result = write_workflow(&git, &repo, plan_writing(&[GATE_FILE, &unwritable]));
    let said = result.error.unwrap().with_surrogates_replaced();
    assert!(!result.wrote && said.starts_with("could not write .github/workflows/aaa") && said.ends_with(&format!(". Already changed: `{GATE_FILE}`")), "{said}");
}

#[test]
fn a_workflow_folder_the_repository_ignores_is_not_forced_in() {
    let isolated = Isolated::new("guard-setup-ignored").unwrap();
    let git = git_in(&isolated, false);
    let (repo, served) = app(&isolated, &git);
    fs::write(repo.join(".gitignore"), "workflows/\n").unwrap();
    run(&git, &repo, &["add", "-A"]);
    run(&git, &repo, &["commit", "-q", "-m", "ignored"]);
    assert_eq!(proposed(&isolated, &git, &repo, &[]).0.error.unwrap().with_surrogates_replaced(), "could not commit the workflow change");
    assert_eq!(run(&git, &served, &["branch", "--list", SETUP_BRANCH]), "");
}

/// Point main at a commit whose tree holds these entries, however git would refuse to stage them.
fn crafted_main(git: &Git, repo: &Path, entries: &[(&str, &str)]) {
    let mut tree = Vec::new();
    for (entry, id) in entries {
        tree.extend(entry.as_bytes());
        tree.push(0);
        tree.extend((0..40).step_by(2).map(|at| u8::from_str_radix(&id[at..at + 2], 16).unwrap()));
    }
    fs::write(repo.join("tree"), tree).unwrap();
    let crafted = run(git, repo, &["hash-object", "-w", "-t", "tree", "--literally", "tree"]);
    let commit = run(git, repo, &["commit-tree", &crafted, "-m", "crafted"]);
    run(git, repo, &["update-ref", "refs/heads/main", &commit]);
}

#[test]
fn a_tree_that_reaches_outside_the_copy_is_refused_with_nothing_written() {
    let isolated = Isolated::new("guard-setup-crafted").unwrap();
    let git = git_in(&isolated, false);
    let (repo, served) = app(&isolated, &git);
    let outside = isolated.folder("outside").unwrap();
    fs::write(repo.join("target"), outside.display().to_string()).unwrap();
    let link = run(&git, &repo, &["hash-object", "-w", "target"]);
    fs::write(repo.join(".gitignore"), "*.log\n").unwrap();
    run(&git, &repo, &["add", ".gitignore"]);
    let inner = run(&git, &repo, &["write-tree"]);
    let taken = format!("refusing to write {GATE_FILE} — something else is stored there or on the way to it; move it away, then run this again");
    let no_copy = "could not create a worktree for the PR";
    let bases = [
        (&[("120000 .github", link.as_str()), ("40000 .github", inner.as_str())][..], taken.as_str()),
        (&[("40000 ..", inner.as_str())], no_copy),
        (&[("120000 .git", link.as_str())], no_copy),
        (&[("40000 .GIT", inner.as_str())], no_copy),
    ];
    for (entries, refusal) in bases {
        crafted_main(&git, &repo, entries);
        let error = proposed(&isolated, &git, &repo, &[]).0.error.unwrap().with_surrogates_replaced();
        assert_eq!(error, refusal, "{entries:?}");
        assert_eq!(run(&git, &served, &["branch", "--list", SETUP_BRANCH]), "", "{entries:?}");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0, "{entries:?}");
    }
}

#[test]
fn nothing_is_pushed_when_the_branch_is_in_use_or_the_file_is_a_link_or_already_the_same() {
    let isolated = Isolated::new("guard-setup-refused").unwrap();
    let git = git_in(&isolated, false);
    let (repo, served) = app(&isolated, &git);
    let error = |repo: &Path| proposed(&isolated, &git, repo, &[]).0.error.unwrap().with_surrogates_replaced();
    run(&git, &repo, &["checkout", "-q", "-b", SETUP_BRANCH]);
    assert_eq!(error(&repo), "could not create a worktree for the PR");
    run(&git, &repo, &["checkout", "-q", "main"]);
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    fs::write(repo.join(GATE_FILE), "name: gate\n").unwrap();
    run(&git, &repo, &["add", "-A"]);
    run(&git, &repo, &["commit", "-q", "-m", "the same gate"]);
    assert_eq!(error(&repo), "could not commit the workflow change");
    fs::remove_file(repo.join(GATE_FILE)).unwrap();
    symlink("../../README.md", repo.join(GATE_FILE)).unwrap();
    run(&git, &repo, &["add", "-A"]);
    run(&git, &repo, &["commit", "-q", "-m", "a link"]);
    assert!(error(&repo).ends_with("it is a symlink or escapes the repo"));
    assert_eq!(run(&git, &served, &["branch", "--list", SETUP_BRANCH]), "");
}

/// Commit these entries on main under exactly these names, each a mode, a path and a content.
fn committed_as_named(git: &Git, repo: &Path, entries: &[(&str, &str, &str)]) {
    for (mode, path, content) in entries {
        fs::write(repo.join(".git/content"), content).unwrap();
        let id = run(git, repo, &["hash-object", "-w", "--no-filters", ".git/content"]);
        run(git, repo, &["-c", "core.ignorecase=false", "update-index", "--add", "--cacheinfo", &format!("{mode},{id},{path}")]);
    }
    run(git, repo, &["commit", "-q", "-m", "exactly named"]);
}

#[test]
fn only_the_workflow_named_is_changed_beside_one_whose_name_differs_in_letter_case() {
    let isolated = Isolated::new("guard-setup-case").unwrap();
    let git = git_in(&isolated, false);
    let (repo, served) = app(&isolated, &git);
    let alike = ".github/workflows/SAW-guard.yml";
    committed_as_named(&git, &repo, &[("100644", alike, "name: mine\n"), ("100644", GATE_FILE, "name: old\n")]);
    let (result, _) = proposed(&isolated, &git, &repo, &[(200, "[]"), (201, OPENED)]);
    assert!(result.submit.is_some(), "{:?}", result.error);
    assert_eq!(run(&git, &served, &["show", &format!("{SETUP_BRANCH}:{GATE_FILE}")]), "name: gate");
    assert_eq!(run(&git, &served, &["show", &format!("{SETUP_BRANCH}:{alike}")]), "name: mine");
    assert_eq!(run(&git, &served, &["diff", "--name-only", &format!("{SETUP_BRANCH}~1"), SETUP_BRANCH]), GATE_FILE);
}

#[test]
fn no_folder_is_made_through_a_link_whose_name_differs_from_a_folder_in_letter_case() {
    let isolated = Isolated::new("guard-setup-link-case").unwrap();
    let git = git_in(&isolated, false);
    let (repo, served) = app(&isolated, &git);
    let outside = isolated.folder("outside").unwrap();
    committed_as_named(&git, &repo, &[("120000", "Lib", &outside.display().to_string()), ("100644", "lib/sub/a.txt", "a\n")]);
    let (result, _) = proposed(&isolated, &git, &repo, &[(200, "[]"), (201, OPENED)]);
    assert!(result.submit.is_some(), "{:?}", result.error);
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    assert_eq!(run(&git, &served, &["diff", "--name-status", &format!("{SETUP_BRANCH}~1"), SETUP_BRANCH]), format!("A\t{GATE_FILE}"));
}

#[test]
fn a_file_where_a_folder_of_the_workflow_goes_is_kept_and_named() {
    let isolated = Isolated::new("guard-setup-in-the-way").unwrap();
    let git = git_in(&isolated, false);
    let (repo, served) = app(&isolated, &git);
    let blob = |content: &str| {
        fs::write(repo.join(".git/content"), content).unwrap();
        run(&git, &repo, &["hash-object", "-w", "--no-filters", ".git/content"])
    };
    let (mine, old) = (blob("mine\n"), blob("old\n"));
    let tree = |entries: &[(&str, &str)]| {
        crafted_main(&git, &repo, entries);
        run(&git, &repo, &["rev-parse", "main^{tree}"])
    };
    let above = |entry: &str, id: &str| tree(&[("40000 .github", &tree(&[(entry, id)]))]);
    let gate = tree(&[("100644 saw-guard.yml", &old)]);
    let bases = [
        ("a file for the first folder", tree(&[("100644 .github", &mine)])),
        ("a file for the second folder", above("100644 workflows", &mine)),
        ("a file and a folder of one name", tree(&[("100644 .github", &mine), ("40000 .github", &tree(&[("40000 workflows", &gate)]))])),
        ("a submodule in a folder at the workflow", above("40000 workflows", &tree(&[("40000 saw-guard.yml", &tree(&[("160000 sub", &old)]))]))),
        ("a submodule at the workflow", above("40000 workflows", &tree(&[("160000 saw-guard.yml", &old)]))),
    ];
    for (name, base) in bases {
        let commit = run(&git, &repo, &["commit-tree", &base, "-m", "base"]);
        run(&git, &repo, &["update-ref", "refs/heads/main", &commit]);
        let error = proposed(&isolated, &git, &repo, &[]).0.error.map(|why| why.with_surrogates_replaced());
        assert_eq!(error, Some(format!("refusing to write {GATE_FILE} — something else is stored there or on the way to it; move it away, then run this again")), "{name}");
        assert_eq!(run(&git, &served, &["branch", "--list", SETUP_BRANCH]), "", "{name}");
    }
}
