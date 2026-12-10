//! Tests for the paths a git request names after its arguments, byte for byte.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use saw_platform::programs::git::{Context, Folders, GitError, Request, prepare};

fn folders() -> Folders {
    Folders { empty_hooks: PathBuf::from("/nonexistent/hooks"), neutral: PathBuf::from("/nonexistent/neutral") }
}

#[test]
fn paths_go_only_after_a_double_dash() {
    let mut request = Request::new(Context::Untrusted, Some(Path::new("/nonexistent/repo")), &["ls-tree", "HEAD"]);
    request.paths = vec![b"a.txt".to_vec()];
    let refused = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new());
    assert!(matches!(refused, Err(GitError::Refused(_))));
}

#[cfg(unix)]
#[test]
fn a_path_that_is_not_utf8_reaches_git_byte_for_byte() {
    use std::os::unix::ffi::OsStrExt;
    let mut request = Request::new(Context::Untrusted, Some(Path::new("/nonexistent/repo")), &["ls-tree", "HEAD", "--"]);
    request.paths = vec![b"dup\xfe.txt".to_vec(), b"dup\xff.txt".to_vec()];
    let prepared = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new());
    let paths: Vec<Vec<u8>> = prepared.map(|invocation| invocation.paths.iter().map(|path| path.as_bytes().to_vec()).collect()).unwrap_or_default();
    assert_eq!(paths, vec![b"dup\xfe.txt".to_vec(), b"dup\xff.txt".to_vec()]);
}
