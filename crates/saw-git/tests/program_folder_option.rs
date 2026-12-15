//! Tests that no context lets a caller point git at a folder of programs to run.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use saw_git::{Context, Folders, GitError, Request, prepare};

fn folders() -> Folders {
    Folders { empty_hooks: PathBuf::from("/nonexistent/hooks"), neutral: PathBuf::from("/nonexistent/neutral") }
}

#[test]
fn an_exec_path_is_refused_in_every_context() {
    let repo = Path::new("/nonexistent/repo");
    let allowed: &[(Context, Option<&Path>, &[&str])] = &[
        (Context::Untrusted, Some(repo), &["rev-parse", "HEAD"]),
        (Context::SawOwned, None, &["rev-parse", "HEAD"]),
        (Context::OperatorPush, None, &["fetch", "origin"]),
        (Context::OperatorConfig, None, &["version"]),
    ];
    for (context, place, command) in allowed {
        let request = Request::new(*context, *place, command);
        prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new()).expect("the command runs without the option");
        for options in [&["--exec-path=/scanned/repo/bin"][..], &["--exec-path", "/scanned/repo/bin"], &["--no-pager", "--exec-path=/x"]] {
            let args: Vec<&str> = options.iter().chain(command.iter()).copied().collect();
            let request = Request::new(*context, *place, &args);
            match prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new()) {
                Err(GitError::Refused(why)) => assert!(why.contains("--exec-path"), "{why}"),
                other => panic!("{args:?} as {} was not refused: {other:?}", context.name()),
            }
        }
    }
}

#[test]
fn an_exec_path_a_caller_sets_in_the_environment_is_refused_in_every_context() {
    let repo = Path::new("/nonexistent/repo");
    let inherited: BTreeMap<OsString, OsString> = [("PATH".into(), "/bin".into()), ("GIT_EXEC_PATH".into(), "/usr/lib/git-core".into())].into();
    let mut callers = inherited.clone();
    callers.insert("GIT_EXEC_PATH".into(), "/scanned/repo/bin".into());
    let named: BTreeMap<OsString, OsString> = [("GIT_EXEC_PATH".into(), "/scanned/repo/bin".into())].into();
    let given: &[(Context, Option<&Path>, &[&str])] = &[
        (Context::Untrusted, Some(repo), &["rev-parse", "HEAD"]),
        (Context::SawOwned, None, &["rev-parse", "HEAD"]),
        (Context::OperatorPush, None, &["fetch", "origin"]),
        (Context::OperatorConfig, None, &["version"]),
    ];
    for (context, place, command) in given {
        let mut request = Request::new(*context, *place, command);
        request.env = Some(&inherited);
        prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &inherited).expect("an inherited exec path is the operator's");
        for (env, repository_variables) in [(Some(&callers), None), (None, Some(&named))] {
            let mut request = Request::new(*context, *place, command);
            request.env = env;
            request.operator_repository_variables = repository_variables;
            match prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &inherited) {
                Err(GitError::Refused(why)) => assert!(why.contains("GIT_EXEC_PATH"), "{why}"),
                other => panic!("GIT_EXEC_PATH as {} was not refused: {other:?}", context.name()),
            }
        }
    }
}

#[test]
fn an_exec_path_given_as_a_setting_value_is_not_an_option() {
    let request = Request::new(Context::Untrusted, Some(Path::new("/nonexistent/repo")), &["-c", "core.commitGraph=--exec-path", "rev-parse", "HEAD"]);
    prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new()).expect("a setting's value is not an option");
}
