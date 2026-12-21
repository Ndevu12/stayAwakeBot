//! Tests for a payload a repository commits under `dist/`: `saw scan`, a clone, a pull and a push
//! each find it.

#![cfg(unix)]

mod support;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_platform::programs::{Asker, FolderAsker};
use saw_platform::sandbox::Isolated;
use support::{Output, real_git, sandbox_path, sandbox_variables, variable};

const SAW: &str = env!("CARGO_BIN_EXE_saw");
const NO_COMMIT: &str = "0000000000000000000000000000000000000000";

/// Build the inert loader sample saw confirms, from its pieces, like the suite's samples.
fn loader_line() -> String {
    ["glo", "bal['!']='inert';", "var _$_", "1e42= 'inert';", "func", "tion s", "fL(w){return w}; var x =s",
     "fL(\"inert\"); ", "glo", "bal[_$_", "1e42[0]]= req", "uire;", "String.from", "CharCode(127);"]
        .concat()
}

/// Run a program in a folder with the sandbox's variables, fed some input.
fn ran(sandbox: &Isolated, program: &Path, args: &[&str], folder: &Path, input: Option<&[u8]>) -> Output {
    let mut environment: BTreeMap<_, _> = sandbox_variables(sandbox).into_iter().collect();
    environment.extend([variable("PATH", sandbox_path(sandbox)), variable("GIT_CONFIG_NOSYSTEM", "1")]);
    let asker = FolderAsker { folder: folder.to_path_buf(), environment, input: input.map(<[u8]>::to_vec), timeout: Duration::from_secs(300) };
    let argv: Vec<String> = std::iter::once(program.display().to_string()).chain(args.iter().map(|arg| arg.to_string())).collect();
    let done = asker.ask(&argv).expect("the program ran and finished in time");
    Output { code: done.code, stdout: done.stdout, stderr: done.stderr }
}

/// Run the real git in a repository with saw's hooks out of the way, giving what it printed.
fn git(sandbox: &Isolated, repo: &Path, args: &[&str]) -> String {
    let settings = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"];
    let argv: Vec<&str> = settings.iter().chain(args).copied().collect();
    let done = ran(sandbox, &real_git(sandbox), &argv, repo, None);
    assert!(done.success(), "git {args:?}: {}", done.said());
    String::from_utf8_lossy(&done.stdout).trim().to_string()
}

fn saw(sandbox: &Isolated, repo: &Path, args: &[&str], input: Option<&[u8]>) -> Output {
    ran(sandbox, Path::new(SAW), args, repo, input)
}

/// Make a repository with one clean commit, giving its folder.
fn repository(sandbox: &Isolated) -> PathBuf {
    let repo = fs::canonicalize(sandbox.folder("repo").unwrap()).unwrap();
    git(sandbox, &repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("index.js"), "module.exports = 1;\n").unwrap();
    git(sandbox, &repo, &["add", "-A"]);
    git(sandbox, &repo, &["commit", "-q", "-m", "first"]);
    repo
}

/// Commit the payload under `dist/`, giving the new commit.
fn commit_the_payload(sandbox: &Isolated, repo: &Path) -> String {
    fs::create_dir_all(repo.join("dist")).unwrap();
    fs::write(repo.join("dist/index.js"), loader_line()).unwrap();
    git(sandbox, repo, &["add", "-A"]);
    git(sandbox, repo, &["commit", "-q", "-m", "bundle"]);
    git(sandbox, repo, &["rev-parse", "HEAD"])
}

#[test]
fn a_scan_finds_a_payload_committed_under_dist() {
    let sandbox = Isolated::new("dist-scan").unwrap();
    let repo = repository(&sandbox);
    commit_the_payload(&sandbox, &repo);
    let done = saw(&sandbox, &repo, &["scan", repo.to_str().unwrap(), "--json"], None);
    assert_eq!(done.code, Some(1), "{}", done.said());
    assert!(String::from_utf8_lossy(&done.stdout).contains("dist/index.js"));
}

#[test]
fn a_clone_finds_a_payload_committed_under_dist() {
    let sandbox = Isolated::new("dist-clone").unwrap();
    let repo = repository(&sandbox);
    let head = commit_the_payload(&sandbox, &repo);
    let done = saw(&sandbox, &repo, &["hook", "run", "post-checkout", NO_COMMIT, &head, "1"], None);
    assert_eq!(done.code, Some(1), "{}", done.said());
}

#[test]
fn a_pull_finds_a_payload_committed_under_dist_after_a_clean_clone() {
    let sandbox = Isolated::new("dist-pull").unwrap();
    let repo = repository(&sandbox);
    let first = git(&sandbox, &repo, &["rev-parse", "HEAD"]);
    let clone = saw(&sandbox, &repo, &["hook", "run", "post-checkout", NO_COMMIT, &first, "1"], None);
    assert_eq!(clone.code, Some(0), "{}", clone.said());
    commit_the_payload(&sandbox, &repo);
    let done = saw(&sandbox, &repo, &["hook", "run", "post-merge", "0"], None);
    assert_eq!(done.code, Some(1), "{}", done.said());
}

#[test]
fn a_pull_with_no_record_finds_a_payload_committed_under_dist() {
    let sandbox = Isolated::new("dist-pull-whole").unwrap();
    let repo = repository(&sandbox);
    commit_the_payload(&sandbox, &repo);
    let done = saw(&sandbox, &repo, &["hook", "run", "post-merge", "0"], None);
    assert_eq!(done.code, Some(1), "{}", done.said());
}

#[test]
fn a_push_finds_a_payload_committed_under_dist() {
    let sandbox = Isolated::new("dist-push").unwrap();
    let repo = repository(&sandbox);
    let head = commit_the_payload(&sandbox, &repo);
    let pushed = format!("refs/heads/main {head} refs/heads/main {NO_COMMIT}\n");
    let done = saw(&sandbox, &repo, &["hook", "run", "pre-push", "origin", "https://example.invalid/repo.git"], Some(pushed.as_bytes()));
    assert_eq!(done.code, Some(1), "{}", done.said());
}
