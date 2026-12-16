//! Tests for the paths a git request names after its arguments, byte for byte.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use saw_git::{Context, Folders, GitError, Request, prepare, reads_named_configuration_only};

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

#[test]
fn a_settings_file_goes_only_to_git_config() {
    let mut request = Request::new(Context::OperatorConfig, None, &["credential", "fill"]);
    request.settings_file = Some(Path::new("/nonexistent/config"));
    let refused = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new());
    assert!(matches!(refused, Err(GitError::Refused(_))));
}

#[cfg(unix)]
#[test]
fn a_settings_file_that_is_not_utf8_follows_file_byte_for_byte() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let file = Path::new(OsStr::from_bytes(b"/nonexistent/r\xff/.git/config"));
    let mut request = Request::new(Context::OperatorConfig, None, &["config", "-z", "--get-regexp", "x"]);
    request.settings_file = Some(file);
    let prepared = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new()).expect("a config read is allowed");
    assert_eq!(prepared.args.last().map(String::as_str), Some("--file"));
    let trailing: Vec<&[u8]> = prepared.paths.iter().map(|path| path.as_bytes()).collect();
    assert_eq!(trailing, vec![&b"/nonexistent/r\xff/.git/config"[..], b"-z", b"--get-regexp", b"x"]);
}

#[test]
fn a_settings_file_named_by_a_relative_path_is_refused() {
    let mut request = Request::new(Context::OperatorConfig, None, &["config", "--get-regexp", "x"]);
    request.settings_file = Some(Path::new("config"));
    let refused = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new());
    assert!(matches!(refused, Err(GitError::Refused(_))));
}

#[test]
fn a_settings_file_of_standard_input_is_refused() {
    let mut request = Request::new(Context::OperatorConfig, None, &["config", "--get-regexp", "x"]);
    request.settings_file = Some(Path::new("-"));
    let refused = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new());
    assert!(matches!(refused, Err(GitError::Refused(_))));
}

#[test]
fn a_settings_file_request_reads_named_configuration_only() {
    let mut request = Request::new(Context::OperatorConfig, None, &["config", "-z", "--get-regexp", "x"]);
    assert!(!reads_named_configuration_only(&request));
    request.settings_file = Some(Path::new("/nonexistent/config"));
    assert!(reads_named_configuration_only(&request));
    let named = Request::new(Context::OperatorConfig, None, &["config", "--file", "/nonexistent/config", "--get", "x"]);
    assert!(reads_named_configuration_only(&named));
}

#[test]
fn a_settings_file_read_in_a_repository_is_refused() {
    let mut request = Request::new(Context::OperatorConfig, Some(Path::new("/nonexistent/repo")), &["config", "--get-regexp", "x"]);
    request.settings_file = Some(Path::new("/nonexistent/config"));
    let refused = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new());
    assert!(matches!(refused, Err(GitError::Refused(_))));
}

#[test]
fn a_named_settings_read_in_a_repository_still_reads_that_repository() {
    let repo = Path::new("/nonexistent/repo");
    for args in [&["config", "--file", "/nonexistent/config", "--get", "x"][..], &["config", "--global", "--get", "x"], &["config", "--blob", "HEAD:x", "--get", "x"]] {
        assert!(!reads_named_configuration_only(&Request::new(Context::Untrusted, Some(repo), args)), "{args:?}");
    }
}

#[cfg(unix)]
#[test]
fn a_git_folder_that_is_not_utf8_reaches_git_byte_for_byte() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let mut request = Request::new(Context::Untrusted, Some(Path::new("/nonexistent/repo")), &["for-each-ref"]);
    request.git_dir = Some(Path::new(OsStr::from_bytes(b"/nonexistent/repo/.git/worktrees/w\xff")));
    let prepared = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new()).expect("a ref listing is allowed");
    assert_eq!(prepared.leading_args.last().map(|option| option.as_bytes()), Some(&b"--git-dir=/nonexistent/repo/.git/worktrees/w\xff"[..]));
}

#[test]
fn a_git_folder_is_named_whole_inside_a_repository() {
    let mut outside = Request::new(Context::OperatorConfig, None, &["config", "--get", "x"]);
    outside.git_dir = Some(Path::new("/nonexistent/repo/.git"));
    let mut relative = Request::new(Context::Untrusted, Some(Path::new("/nonexistent/repo")), &["for-each-ref"]);
    relative.git_dir = Some(Path::new(".git"));
    for request in [outside, relative] {
        assert!(matches!(prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new()), Err(GitError::Refused(_))));
    }
}

#[cfg(unix)]
#[test]
fn a_followed_line_names_its_path_byte_for_byte() {
    use std::os::unix::ffi::OsStrExt;
    use saw_git::FollowedLine;
    let mut request = Request::new(Context::Untrusted, Some(Path::new("/nonexistent/repo")), &["log", "-1", "HEAD", "--"]);
    request.followed_line = Some(FollowedLine { line: 7, path: b"c\xff.js" });
    let prepared = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new()).expect("a log is allowed");
    let trailing: Vec<&[u8]> = prepared.paths.iter().map(|path| path.as_bytes()).take(2).collect();
    assert_eq!(trailing, vec![&b"-L"[..], b"7,7:c\xff.js"]);
}

#[test]
fn a_followed_line_goes_only_to_git_log() {
    let mut request = Request::new(Context::Untrusted, Some(Path::new("/nonexistent/repo")), &["show", "HEAD", "--"]);
    request.followed_line = Some(saw_git::FollowedLine { line: 1, path: b"a.js" });
    let refused = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new());
    assert!(matches!(refused, Err(GitError::Refused(_))));
}
