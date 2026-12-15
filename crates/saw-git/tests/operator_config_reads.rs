//! Tests that a read of the operator's configuration runs only a read, with only what the caller may set.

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
fn a_setting_given_on_the_command_line_is_refused() {
    let given: &[&[&str]] = &[
        &["-c", "credential.https://example.com.helper=!sh -c x"],
        &["-c", "credential..helper=!sh -c x"],
        &["-c", "user.name=x"],
        &["--config-env=credential.helper=HELPER"],
        &["--config-env", "credential.helper=HELPER"],
    ];
    for options in given {
        let args: Vec<&str> = options.iter().chain(&["credential", "fill"]).copied().collect();
        let request = Request::new(Context::OperatorConfig, None, &args);
        let name = options[0].split('=').next().unwrap_or(options[0]);
        assert_refused_naming(prepared(&request, &BTreeMap::new()), name);
    }
}

#[test]
fn a_variable_off_the_callers_list_is_refused() {
    let inherited = written(&[("PATH", "/bin"), ("HOME", "/home/operator")]);
    for name in ["HOME", "XDG_CONFIG_HOME", "GIT_ASKPASS", "SSH_ASKPASS", "GIT_EDITOR", "EDITOR", "GIT_EXEC_PATH", "PATH", "GIT_SSH_COMMAND"] {
        let mut callers = inherited.clone();
        callers.insert(OsString::from(name), OsString::from("/scanned/repo"));
        let mut request = Request::new(Context::OperatorConfig, None, &["credential", "fill"]);
        request.env = Some(&callers);
        assert_refused_naming(prepared(&request, &inherited), name);
        let named = written(&[(name, "/scanned/repo")]);
        let mut request = Request::new(Context::OperatorConfig, None, &["credential", "fill"]);
        request.operator_repository_variables = Some(&named);
        assert_refused_naming(prepared(&request, &inherited), name);
    }
}

#[test]
fn only_a_read_of_settings_runs() {
    let given: &[&[&str]] = &[
        &["config", "--file", "/scanned/repo/.git/config", "--edit"],
        &["config", "-e"],
        &["config", "--edit"],
        &["config", "--add", "a.b", "c"],
        &["config", "a.b", "c"],
        &["config", "a.b"],
        &["config", "--unset", "a.b"],
        &["config", "--unset-all", "a.b"],
        &["config", "--replace-all", "a.b", "c"],
        &["config", "--rename-section", "a", "b"],
        &["config", "--remove-section", "a"],
        &["config", "--local", "--get", "a.b"],
        &["config", "--blob", "HEAD:x", "--get", "a.b"],
        &["config", "--get", "a.b", "--list"],
        &["config", "--get"],
        &["config", "--list", "a.b"],
    ];
    for args in given {
        let request = Request::new(Context::OperatorConfig, None, args);
        assert!(matches!(prepared(&request, &BTreeMap::new()), Err(GitError::Refused(_))), "{args:?} was not refused");
    }
}

#[test]
fn the_reads_saw_makes_still_run() {
    let file = Path::new("/nonexistent/config");
    let given: &[(&[&str], Option<&Path>)] = &[
        (&["config", "-z", "--show-origin", "--get-regexp", "credential"], None),
        (&["config", "-z", "--show-origin", "--get-regexp", "credential"], Some(file)),
        (&["config", "--type=bool", "--get", "extensions.worktreeConfig"], Some(file)),
        (&["config", "--global", "--list", "-z"], None),
    ];
    let inherited = written(&[("PATH", "/bin"), ("HOME", "/home/operator"), ("GIT_CONFIG_GLOBAL", "/home/operator/.gitconfig"), ("GIT_DIR", "/operator/.git")]);
    let mut untranslated = inherited.clone();
    untranslated.insert(OsString::from("LC_ALL"), OsString::from("C"));
    for (args, settings_file) in given {
        let mut request = Request::new(Context::OperatorConfig, None, args);
        request.settings_file = *settings_file;
        request.env = Some(&untranslated);
        prepared(&request, &inherited).unwrap_or_else(|error| panic!("{args:?} was refused: {error:?}"));
    }
}

#[test]
fn an_inherited_variable_the_caller_drops_is_refused() {
    let inherited = written(&[("PATH", "/bin"), ("HOME", "/home/operator"), ("GIT_CONFIG_NOSYSTEM", "1"), ("GIT_CONFIG_GLOBAL", "/home/operator/.gitconfig")]);
    for name in ["HOME", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "PATH"] {
        let mut callers = inherited.clone();
        callers.remove(std::ffi::OsStr::new(name));
        let mut request = Request::new(Context::OperatorConfig, None, &["config", "--global", "--list", "-z"]);
        request.env = Some(&callers);
        assert_refused_naming(prepared(&request, &inherited), name);
    }
}
