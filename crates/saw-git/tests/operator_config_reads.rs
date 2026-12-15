//! Tests that a read of the operator's configuration refuses a caller that locates a repository or settings file.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use saw_git::{Context, Folders, GitError, Request, prepare};

const LOCATIONS: &[&str] = &[
    "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_CEILING_DIRECTORIES", "GIT_PREFIX",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
];
const SETTINGS_FILES: &[&str] = &["GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM"];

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

#[test]
fn a_settings_file_the_callers_environment_changes_is_refused() {
    let inherited = written(&[("PATH", "/bin"), ("GIT_CONFIG_GLOBAL", "/operator/.gitconfig"), ("GIT_CONFIG_NOSYSTEM", "1")]);
    for name in SETTINGS_FILES {
        let mut callers = inherited.clone();
        callers.insert(OsString::from(name), OsString::from("/scanned/repo/.git/config"));
        let mut request = Request::new(Context::OperatorConfig, None, &["config", "--global", "--list", "-z"]);
        request.env = Some(&callers);
        assert_refused_naming(prepared(&request, &inherited), name);
    }
}

#[test]
fn the_operators_own_settings_files_still_pass() {
    let inherited = written(&[("PATH", "/bin"), ("GIT_CONFIG_GLOBAL", "/operator/.gitconfig"), ("GIT_CONFIG_SYSTEM", "/operator/system")]);
    let mut callers = inherited.clone();
    callers.insert(OsString::from("LC_ALL"), OsString::from("C"));
    for env in [None, Some(&callers)] {
        let mut request = Request::new(Context::OperatorConfig, None, &["config", "--global", "--list", "-z"]);
        request.env = env;
        let invocation = prepared(&request, &inherited).expect("the operator's own settings files are read");
        assert_eq!(invocation.env.get(&OsString::from("GIT_CONFIG_GLOBAL")), Some(&OsString::from("/operator/.gitconfig")));
    }
}

#[test]
fn an_option_that_names_a_repository_or_folder_is_refused() {
    let given: &[(&[&str], &str)] = &[
        (&["-C", "/scanned/repo"], "-C"),
        (&["--git-dir=/scanned/repo/.git"], "--git-dir"),
        (&["--git-dir", "/scanned/repo/.git"], "--git-dir"),
        (&["--work-tree=/scanned/repo"], "--work-tree"),
        (&["--work-tree", "/scanned/repo"], "--work-tree"),
        (&["--namespace=n"], "--namespace"),
        (&["--namespace", "n"], "--namespace"),
        (&["--super-prefix=sub/"], "--super-prefix"),
        (&["--bare"], "--bare"),
        (&["--no-pager", "-C", "/scanned/repo"], "-C"),
    ];
    for (options, name) in given {
        for command in [&["credential", "fill"][..], &["config", "--get-regexp", "credential"], &["version"]] {
            let args: Vec<&str> = options.iter().chain(command).copied().collect();
            let request = Request::new(Context::OperatorConfig, None, &args);
            assert_refused_naming(prepared(&request, &BTreeMap::new()), name);
        }
    }
}

#[test]
fn a_location_option_given_as_a_setting_value_is_not_an_option() {
    let request = Request::new(Context::OperatorConfig, None, &["-c", "user.name=-C", "config", "--get", "user.name"]);
    prepared(&request, &BTreeMap::new()).expect("a setting's value is not an option");
}
