//! Tests for the paths a git request names after its arguments, byte for byte.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use saw_git::calls::{
    CONFIG_GLOBAL_LIST, FILE_SETTINGS_WITH_ORIGIN, FOR_EACH_REF_TIPS, LS_TREE_ALL, REV_PARSE_REVISION, REV_PARSE_TOP_LEVEL, STORED_LINE_WRITTEN,
    VAR_SCOPE_FILE,
};
use saw_git::{Folders, GitError, Request, prepare};

fn folders() -> Folders {
    Folders { empty_hooks: PathBuf::from("/nonexistent/hooks"), neutral: PathBuf::from("/nonexistent/neutral") }
}

#[test]
fn paths_go_only_after_a_double_dash() {
    let mut request = Request::new(Some(Path::new("/nonexistent/repo")), LS_TREE_ALL.with(&["HEAD"]));
    request.paths = vec![b"a.txt".to_vec()];
    let refused = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new());
    assert!(matches!(refused, Err(GitError::Refused(_))));
}

#[cfg(unix)]
#[test]
fn a_path_that_is_not_utf8_reaches_git_byte_for_byte() {
    use std::os::unix::ffi::OsStrExt;
    let mut request = Request::new(Some(Path::new("/nonexistent/repo")), saw_git::calls::LS_TREE_AT.with(&["HEAD"]));
    request.paths = vec![b"dup\xfe.txt".to_vec(), b"dup\xff.txt".to_vec()];
    let prepared = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new());
    let paths: Vec<Vec<u8>> = prepared.map(|invocation| invocation.paths.iter().map(|path| path.as_bytes().to_vec()).collect()).unwrap_or_default();
    assert_eq!(paths, vec![b"dup\xfe.txt".to_vec(), b"dup\xff.txt".to_vec()]);
}

#[test]
fn a_settings_file_goes_only_to_git_config() {
    let mut request = Request::new(None, VAR_SCOPE_FILE.with(&["GIT_CONFIG_GLOBAL"]));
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
    let mut request = Request::new(None, FILE_SETTINGS_WITH_ORIGIN.with(&["x"]));
    request.settings_file = Some(file);
    let prepared = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new()).expect("a config read is allowed");
    assert_eq!(prepared.args.last().map(String::as_str), Some("--file"));
    let trailing: Vec<&[u8]> = prepared.paths.iter().map(|path| path.as_bytes()).collect();
    assert_eq!(trailing, vec![&b"/nonexistent/r\xff/.git/config"[..], b"-z", b"--show-origin", b"--get-regexp", b"--", b"x"]);
}

#[test]
fn a_settings_file_named_by_a_relative_path_is_refused() {
    let mut request = Request::new(None, FILE_SETTINGS_WITH_ORIGIN.with(&["x"]));
    request.settings_file = Some(Path::new("config"));
    let refused = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new());
    assert!(matches!(refused, Err(GitError::Refused(_))));
}

#[test]
fn a_settings_file_of_standard_input_is_refused() {
    let mut request = Request::new(None, FILE_SETTINGS_WITH_ORIGIN.with(&["x"]));
    request.settings_file = Some(Path::new("-"));
    let refused = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new());
    assert!(matches!(refused, Err(GitError::Refused(_))));
}

#[test]
fn a_call_that_reads_a_settings_file_is_refused_without_one() {
    let request = Request::new(None, FILE_SETTINGS_WITH_ORIGIN.with(&["x"]));
    let refused = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new());
    assert!(matches!(refused, Err(GitError::Refused(_))));
}

#[test]
fn a_settings_file_read_in_a_repository_is_refused() {
    let mut request = Request::new(Some(Path::new("/nonexistent/repo")), FILE_SETTINGS_WITH_ORIGIN.with(&["x"]));
    request.settings_file = Some(Path::new("/nonexistent/config"));
    let refused = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new());
    assert!(matches!(refused, Err(GitError::Refused(_))));
}

#[cfg(unix)]
#[test]
fn a_git_folder_that_is_not_utf8_reaches_git_byte_for_byte() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let mut request = Request::new(Some(Path::new("/nonexistent/repo")), FOR_EACH_REF_TIPS.with(&["refs/"]));
    request.git_dir = Some(Path::new(OsStr::from_bytes(b"/nonexistent/repo/.git/worktrees/w\xff")));
    let prepared = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new()).expect("a ref listing is allowed");
    assert_eq!(prepared.leading_args.last().map(|option| option.as_bytes()), Some(&b"--git-dir=/nonexistent/repo/.git/worktrees/w\xff"[..]));
}

#[test]
fn a_git_folder_is_named_whole_inside_a_repository() {
    let mut outside = Request::new(None, FOR_EACH_REF_TIPS.with(&["refs/"]));
    outside.git_dir = Some(Path::new("/nonexistent/repo/.git"));
    let mut relative = Request::new(Some(Path::new("/nonexistent/repo")), FOR_EACH_REF_TIPS.with(&["refs/"]));
    relative.git_dir = Some(Path::new(".git"));
    let mut not_taken = Request::new(Some(Path::new("/nonexistent/repo")), REV_PARSE_TOP_LEVEL.call());
    not_taken.git_dir = Some(Path::new("/nonexistent/repo/.git"));
    let mut operator = Request::new(None, CONFIG_GLOBAL_LIST.call());
    operator.git_dir = Some(Path::new("/nonexistent/repo/.git"));
    for request in [outside, relative, not_taken, operator] {
        assert!(matches!(prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new()), Err(GitError::Refused(_))));
    }
}

#[cfg(unix)]
#[test]
fn a_followed_line_names_its_path_byte_for_byte() {
    use std::os::unix::ffi::OsStrExt;
    let request = Request::new(Some(Path::new("/nonexistent/repo")), STORED_LINE_WRITTEN.with_bytes(&[b"7,7:c\xff.js", b"HEAD"]));
    let prepared = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new()).expect("a followed line is allowed");
    let written: Vec<&[u8]> = prepared.arguments().map(OsStrExt::as_bytes).collect();
    assert!(written.contains(&&b"-L7,7:c\xff.js"[..]), "{written:?}");
    assert_eq!(written.last(), Some(&&b"--"[..]));
}

#[test]
fn a_followed_line_is_one_line_of_a_named_file() {
    let unfit: [&[u8]; 6] = [b"7,8:a.js", b"7,7:", b"0,0:a.js", b"7:a.js", b"7,7:a\0.js", b"x,x:a.js"];
    for value in unfit {
        let request = Request::new(Some(Path::new("/nonexistent/repo")), STORED_LINE_WRITTEN.with_bytes(&[value, b"HEAD"]));
        let refused = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new());
        assert!(matches!(refused, Err(GitError::Refused(_))), "{value:?}");
    }
}

#[test]
fn only_a_followed_line_takes_bytes_that_are_not_utf8() {
    let request = Request::new(Some(Path::new("/nonexistent/repo")), REV_PARSE_REVISION.with_bytes(&[b"HEAD\xff"]));
    let refused = prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new());
    assert!(matches!(refused, Err(GitError::Refused(_))));
}

#[cfg(unix)]
#[test]
fn a_folder_with_a_link_to_the_stand_in_comes_last_on_the_path_of_saws_own_git() {
    let isolated = saw_platform::sandbox::Isolated::new("git-paths-standin").unwrap();
    let folder = |name: &str| isolated.folder(name).unwrap();
    let (saws, own, real, installed) = (folder("saws"), folder("own"), folder("real"), folder("installed"));
    let standin = installed.join("saw-git-standin");
    for (program, text) in [(&standin, "\x7fELF"), (&own.join("git"), "#!/bin/sh\nexec git \"$@\"\n"), (&real.join("git"), "\x7fELF")] {
        std::fs::write(program, text).unwrap();
    }
    std::os::unix::fs::symlink(&standin, saws.join("git")).unwrap();
    let path = |order: [&std::path::PathBuf; 3]| std::env::join_paths(order).unwrap();
    let inherited = BTreeMap::from([("PATH".into(), path([&saws, &own, &real]))]);
    let request = Request::new(None, REV_PARSE_REVISION.with(&["HEAD"]));
    let prepared = prepare(&request, Some(&real.join("git")), &folders(), &inherited).unwrap();
    assert_eq!(prepared.env.get(std::ffi::OsStr::new("PATH")), Some(&path([&real, &own, &saws])));
}
