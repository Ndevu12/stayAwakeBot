//! Tests that a git call repeats the options an operator's command names its repository with only
//! where it takes them, and only options that name a repository.

#![cfg(unix)]

use saw_git::calls::location_options::refusal;
use saw_git::calls::{REV_PARSE_IS_BARE, REV_PARSE_REPOSITORY_OF_A_COMMAND};
use saw_git::{Folders, Git, GitError, Request};
use saw_platform::sandbox::Isolated;

#[test]
fn a_command_naming_its_own_repository_options_reaches_only_the_calls_that_take_them() {
    let options = ["--git-dir=/a".to_string(), "--work-tree=/b".to_string(), "--bare".to_string(), "-c".to_string(), "core.worktree=/c".to_string()];
    assert_eq!(refusal(&options), None);
    for refused in [&["--exec-path=/x"][..], &["-c", "core.pager=x"], &["-c"], &["--git-dir="]] {
        let given: Vec<String> = refused.iter().map(|word| word.to_string()).collect();
        assert!(refusal(&given).is_some(), "{given:?}");
    }
    let isolated = Isolated::new("classify-location-options").unwrap();
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
    let mut request = Request::new(Some(isolated.root()), REV_PARSE_IS_BARE.call());
    request.command_location_options = vec!["--bare".into()];
    assert!(matches!(git.run(&request), Err(GitError::Refused(_))));
    let mut request = Request::new(Some(isolated.root()), REV_PARSE_REPOSITORY_OF_A_COMMAND.call());
    request.command_location_options = vec!["--exec-path=/x".into()];
    assert!(matches!(git.run(&request), Err(GitError::Refused(_))));
}
