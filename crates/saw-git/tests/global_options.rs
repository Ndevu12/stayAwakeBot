//! Tests that git runs only with the global options a registered call writes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use saw_git::calls::{CAT_FILE_BATCH_CHECK, STORED_REPOSITORY_KIND, registered_call};
use saw_git::{Context, Folders, GitError, Request, prepare};

const CONTEXTS: [Context; 4] = [Context::Untrusted, Context::SawOwned, Context::OperatorPush, Context::OperatorConfig];

fn folders() -> Folders {
    Folders { empty_hooks: PathBuf::from("/nonexistent/hooks"), neutral: PathBuf::from("/nonexistent/neutral") }
}

fn refused_everywhere(args: &[&str]) {
    let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
    for context in CONTEXTS {
        assert!(matches!(registered_call(context, &args), Err(GitError::Refused(_))), "{args:?} as {} was not refused", context.name());
    }
}

#[test]
fn an_option_that_takes_the_next_argument_never_hides_the_command() {
    for args in [
        &["--attr-source", "version", "-c", "alias.x=!touch marker", "x"][..],
        &["--attr-source", "version", "-C", "/scanned/repo", "config", "--get", "credential.helper"],
        &["--shallow-file", "version", "-c", "alias.x=!touch marker", "x"],
        &["--attr-source", "cat-file", "-c", "alias.x=!touch marker", "x"],
    ] {
        refused_everywhere(args);
    }
}

#[test]
fn an_option_off_the_list_is_refused_in_every_form() {
    for options in [
        &["--attr-source=HEAD"][..], &["--shallow-file=/x"], &["--literal-pathspecs"], &["--no-pager"], &["-p"],
        &["--git-dir", "/x"], &["--git-di=/x"], &["--git-dir=/x"], &["--exec-path"], &["-C", "/x"], &["--config-env=a.b=C"], &["--unknown"],
    ] {
        let args: Vec<&str> = options.iter().chain(&["rev-parse", "--verify", "HEAD"]).copied().collect();
        refused_everywhere(&args);
    }
}

#[test]
fn the_options_saws_calls_write_still_run() {
    let repo = Path::new("/nonexistent/repo");
    let git = Some(Path::new("/usr/bin/git"));
    prepare(&Request::new(Some(repo), STORED_REPOSITORY_KIND.call()), git, &folders(), &BTreeMap::new()).expect("a setting a call writes runs");
    let mut request = Request::new(Some(repo), CAT_FILE_BATCH_CHECK.call());
    request.git_dir = Some(Path::new("/nonexistent/repo/.git"));
    prepare(&request, git, &folders(), &BTreeMap::new()).expect("a folder a call names runs");
}

#[test]
fn a_setting_off_the_list_is_refused_in_every_context() {
    for args in [
        &["-c", "alias.x=!touch marker", "x"][..],
        &["-c", "credential.https://example.com.helper=!touch marker", "credential", "fill"],
        &["-c", "gpg.program=/tmp/marker", "-c", "log.showSignature=true", "log", "-1"],
        &["-c", "gpg.program=/tmp/marker", "-c", "pretty.x=%G?", "log", "--format=x"],
        &["-c", "core.commitGraph=false", "-c", "Pretty.X=%G?", "log", "--format=X"],
        &["-c", "core.x.commitGraph=false", "rev-list", "--all"],
        &["-c", "core.sshCommand=touch marker", "fetch", "origin"],
    ] {
        refused_everywhere(args);
    }
}

#[test]
fn a_setting_runs_only_as_its_call_writes_it() {
    for key in ["CORE.COMMITGRAPH", "core.commitgraph", "Core.CommitGraph"] {
        let setting = format!("{key}=false");
        refused_everywhere(&["-c", &setting, "rev-parse", "--is-shallow-repository", "--is-bare-repository"]);
    }
}
