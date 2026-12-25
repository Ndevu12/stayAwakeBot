//! What a push check had no time to judge is judged by the next push.
#![cfg(unix)]

mod support;

use std::path::Path;

use saw_platform::sandbox::Isolated;
use support::payload_repository::{commit_the_payload, git, ran, repository};
use support::{Output, real_git, script};

/// Check a push of `main` to a remote that has a commit, with a folder searched for git first and a time limit in seconds.
fn pushed(sandbox: &Isolated, repo: &Path, remote_has: &str, git_folder: &Path, seconds: u32) -> Output {
    let line = format!("refs/heads/main {} refs/heads/main {remote_has}\n", git(sandbox, repo, &["rev-parse", "HEAD"]));
    let typed = format!(
        "PATH='{}':\"$PATH\" SAW_HOOK_TIMEOUT={seconds} exec '{}' hook run pre-push origin https://example.invalid/repo.git",
        git_folder.display(),
        env!("CARGO_BIN_EXE_saw")
    );
    ran(sandbox, Path::new("/bin/sh"), &["-c", &typed], repo, Some(line.as_bytes()))
}

#[test]
fn a_payload_a_push_check_had_no_time_for_is_named_by_the_next_push() {
    let sandbox = Isolated::new("push-cut-short").unwrap();
    let repo = repository(&sandbox);
    git(&sandbox, &repo, &["config", "remote.origin.url", "https://example.invalid/repo.git"]);
    let first = git(&sandbox, &repo, &["rev-parse", "HEAD"]);
    let carrier = commit_the_payload(&sandbox, &repo);
    git(&sandbox, &repo, &["rm", "-q", "-r", "dist"]);
    git(&sandbox, &repo, &["commit", "-q", "-m", "clean again"]);
    let real = real_git(&sandbox);
    let stalling = sandbox.folder("stalling-git").unwrap();
    script(&stalling.join("git"), &format!("#!/bin/sh\ncase \" $* \" in *' cat-file blob '*) exec sleep 60;; esac\nexec '{}' \"$@\"\n", real.display()));

    let cut_short = pushed(&sandbox, &repo, &first, &stalling, 6);
    assert_eq!(cut_short.code, Some(2), "{}", cut_short.said());
    assert!(cut_short.said().contains("not fully checked"), "{}", cut_short.said());
    assert!(!cut_short.said().contains("could not be kept"), "{}", cut_short.said());

    let now_there = git(&sandbox, &repo, &["rev-parse", "HEAD"]);
    git(&sandbox, &repo, &["update-ref", "refs/remotes/origin/main", &now_there]);
    git(&sandbox, &repo, &["commit", "-q", "--allow-empty", "-m", "more"]);
    let next = pushed(&sandbox, &repo, &now_there, real.parent().unwrap(), 120);
    assert_eq!(next.code, Some(1), "{}", next.said());
    assert!(next.said().contains("dist/index.js") && next.said().contains(&carrier[..7]), "{}", next.said());
}
