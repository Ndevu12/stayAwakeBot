//! Tests that a hook and a governed update scan the folder they are for, whatever its path holds and
//! whatever repository is around it.

#![cfg(unix)]

mod support;

use std::ffi::OsStr;
use std::fs;
use std::path::Path;

use saw_platform::sandbox::Isolated;
use support::payload_repository::{commit_the_payload, git, repository, repository_named, saw};

/// Give what the hook answers after a merge brings the payload into a repository.
fn after_a_merge_brings_the_payload(sandbox: &Isolated, repo: &Path) -> Option<i32> {
    commit_the_payload(sandbox, repo);
    saw(sandbox, repo, &["hook", "run", "post-merge", "0"], None).code
}

#[cfg(target_os = "linux")]
#[test]
fn a_hook_scans_a_repository_whose_path_is_not_utf_8() {
    use std::os::unix::ffi::OsStrExt;
    let sandbox = Isolated::new("hook-bytes").unwrap();
    let repo = repository_named(&sandbox, OsStr::from_bytes(b"caf\xe9"));
    assert_eq!(after_a_merge_brings_the_payload(&sandbox, &repo), Some(1));
}

#[test]
fn a_hook_scans_a_repository_whose_name_ends_in_a_line_ending() {
    let sandbox = Isolated::new("hook-ending").unwrap();
    let repo = repository_named(&sandbox, OsStr::new("app\r"));
    assert_eq!(after_a_merge_brings_the_payload(&sandbox, &repo), Some(1));
}

#[test]
fn a_hook_scans_a_repository_whose_name_reads_as_a_pattern() {
    let sandbox = Isolated::new("hook-pattern").unwrap();
    repository_named(&sandbox, OsStr::new("app"));
    let repo = repository_named(&sandbox, OsStr::new("app*old"));
    assert_eq!(after_a_merge_brings_the_payload(&sandbox, &repo), Some(1));
}

#[test]
fn a_governed_update_is_scanned_when_the_temporary_folder_is_in_a_repository() {
    let sandbox = Isolated::new("govern-around").unwrap();
    let root = fs::canonicalize(sandbox.root()).unwrap();
    let temporary = root.join("tmp");
    fs::create_dir_all(&temporary).unwrap();
    git(&sandbox, &temporary, &["init", "-q", "-b", "main"]);
    fs::write(temporary.join("index.js"), "module.exports = 2;\n").unwrap();
    let upstream = repository(&sandbox);
    let clone = root.join("clone");
    git(&sandbox, &root, &["clone", "-q", upstream.to_str().unwrap(), clone.to_str().unwrap()]);
    fs::write(upstream.join("index.js"), "module.exports = 3;\n").unwrap();
    commit_the_payload(&sandbox, &upstream);
    git(&sandbox, &clone, &["fetch", "-q"]);
    let holding = root.join("holding");
    let (repo, into) = (clone.to_str().unwrap(), holding.to_str().unwrap());
    let checked = saw(&sandbox, &clone, &["govern", "prepare", "--repo", repo, "--into", into, "--tool", "git", "--", "merge", "--ff-only", "origin/main"], None);
    assert_eq!(checked.code, Some(1), "{}{}", String::from_utf8_lossy(&checked.stdout), checked.said());
}
