//! Tests that no context lets a caller point git at a folder of programs to run.

use std::collections::BTreeMap;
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
