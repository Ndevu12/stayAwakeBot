//! Tests that a read of the operator's configuration refuses a caller that locates a repository.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use saw_git::{Context, Folders, GitError, Request, prepare};

const LOCATIONS: &[&str] = &[
    "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_CEILING_DIRECTORIES", "GIT_PREFIX",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
];

fn folders() -> Folders {
    Folders { empty_hooks: PathBuf::from("/nonexistent/hooks"), neutral: PathBuf::from("/nonexistent/neutral") }
}

fn written(pairs: &[(&str, &str)]) -> BTreeMap<OsString, OsString> {
    pairs.iter().map(|(name, value)| (OsString::from(name), OsString::from(value))).collect()
}

fn prepared(request: &Request, inherited: &BTreeMap<OsString, OsString>) -> Result<saw_platform::programs::Invocation, GitError> {
    prepare(request, Some(Path::new("/usr/bin/git")), &folders(), inherited)
}

fn assert_refused_naming(answer: Result<saw_platform::programs::Invocation, GitError>, name: &str) {
    match answer {
        Err(GitError::Refused(why)) => assert!(why.contains(name), "{why}"),
        other => panic!("{name} was not refused: {other:?}"),
    }
}

#[test]
fn a_location_among_the_operators_repository_variables_is_refused() {
    let inherited = written(&[("PATH", "/bin")]);
    for name in LOCATIONS {
        let named = written(&[(name, "/scanned/repo/.git")]);
        let mut request = Request::new(Context::OperatorConfig, None, &["config", "--get-regexp", "credential"]);
        request.operator_repository_variables = Some(&named);
        assert_refused_naming(prepared(&request, &inherited), name);
    }
}

#[test]
fn a_location_the_callers_environment_sets_is_refused() {
    let inherited = written(&[("PATH", "/bin"), ("GIT_DIR", "/operator/.git")]);
    for name in LOCATIONS {
        let mut callers = inherited.clone();
        callers.insert(OsString::from(name), OsString::from("/scanned/repo/.git"));
        let mut request = Request::new(Context::OperatorConfig, None, &["config", "--get-regexp", "credential"]);
        request.env = Some(&callers);
        assert_refused_naming(prepared(&request, &inherited), name);
    }
}

#[test]
fn a_location_merely_inherited_is_left_out_not_refused() {
    let inherited = written(&[("PATH", "/bin"), ("GIT_DIR", "/operator/.git"), ("GIT_WORK_TREE", "/operator")]);
    let mut callers = inherited.clone();
    callers.insert(OsString::from("LC_ALL"), OsString::from("C"));
    let mut request = Request::new(Context::OperatorConfig, None, &["config", "--get-regexp", "credential"]);
    request.env = Some(&callers);
    let invocation = prepared(&request, &inherited).expect("an inherited location is not the caller's");
    assert!(!invocation.env.contains_key(&OsString::from("GIT_DIR")));
    assert!(!invocation.env.contains_key(&OsString::from("GIT_WORK_TREE")));
}
