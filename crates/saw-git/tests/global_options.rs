//! Tests that git runs only with the global options saw's own callers give.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use saw_git::{Context, Folders, GitError, Request, prepare};

fn folders() -> Folders {
    Folders { empty_hooks: PathBuf::from("/nonexistent/hooks"), neutral: PathBuf::from("/nonexistent/neutral") }
}

fn answer(context: Context, repo: Option<&Path>, args: &[&str]) -> Result<saw_platform::programs::Invocation, GitError> {
    prepare(&Request::new(context, repo, args), Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new())
}

#[test]
fn an_option_that_takes_the_next_argument_never_hides_the_command() {
    let repo = Path::new("/nonexistent/repo");
    let given: &[(Context, Option<&Path>, &[&str], &str)] = &[
        (Context::OperatorConfig, None, &["--attr-source", "version", "-c", "alias.x=!touch marker", "x"], "--attr-source"),
        (Context::OperatorConfig, None, &["--attr-source", "version", "-C", "/scanned/repo", "config", "--get", "credential.helper"], "--attr-source"),
        (Context::OperatorConfig, None, &["--shallow-file", "version", "-c", "alias.x=!touch marker", "x"], "--shallow-file"),
        (Context::Untrusted, Some(repo), &["--attr-source", "cat-file", "-c", "alias.x=!touch marker", "x"], "--attr-source"),
    ];
    for (context, place, args, name) in given {
        match answer(*context, *place, args) {
            Err(GitError::Refused(why)) => assert!(why.contains(name), "{why}"),
            other => panic!("{args:?} as {} was not refused: {other:?}", context.name()),
        }
    }
}

#[test]
fn an_option_off_the_list_is_refused_in_every_form() {
    let repo = Path::new("/nonexistent/repo");
    for options in [
        &["--attr-source=HEAD"][..], &["--shallow-file=/x"], &["--literal-pathspecs"], &["--no-pager"], &["-p"],
        &["--git-dir", "/x"], &["--git-di=/x"], &["--exec-path"], &["-C", "/x"], &["--config-env=a.b=C"], &["--unknown"],
    ] {
        let args: Vec<&str> = options.iter().chain(&["rev-parse", "HEAD"]).copied().collect();
        let name = options[0].split('=').next().unwrap_or(options[0]);
        match answer(Context::Untrusted, Some(repo), &args) {
            Err(GitError::Refused(why)) => assert!(why.contains(name), "{why}"),
            other => panic!("{args:?} was not refused: {other:?}"),
        }
    }
}

#[test]
fn the_options_saws_callers_give_still_run() {
    let repo = Path::new("/nonexistent/repo");
    answer(Context::Untrusted, Some(repo), &["-c", "core.commitGraph=false", "rev-list", "--all"]).expect("a setting saw gives runs");
    answer(Context::Untrusted, Some(repo), &["--git-dir=/nonexistent/repo/.git", "cat-file", "--batch-check"]).expect("a folder saw names runs");
}
