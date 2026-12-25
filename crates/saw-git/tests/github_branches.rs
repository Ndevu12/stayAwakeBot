//! Tests that listing a GitHub repository's fix branches tries HTTPS then SSH, remembers what reached
//! it, and gives none when neither did, against a runner that answers as GitHub would.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;
use std::sync::Mutex;

use saw_git::remote::{GitRunner, GithubCloner, GithubToken};
use saw_git::{Folders, GitError, Request, prepare};
use saw_platform::programs::{Finished, Invocation};
use saw_platform::sandbox::Isolated;

const SLUG: &str = "your-org/your-repo";
const LISTED: &str = "1111111111111111111111111111111111111111\trefs/heads/security/auto-clean-main\n2222222222222222222222222222222222222222\trefs/heads/security/auto-clean\n";

/// Prepares and keeps each request, and lists branches over each transport named to reach GitHub.
struct Answering {
    inherited: BTreeMap<OsString, OsString>,
    folders: Folders,
    reaching: Vec<&'static str>,
    seen: Mutex<Vec<Invocation>>,
}

impl GitRunner for Answering {
    fn run(&self, request: &Request<'_>) -> Result<Finished, GitError> {
        let invocation = prepare(request, Some(Path::new("/usr/bin/git")), &self.folders, &self.inherited)?;
        let reached = self.reaching.iter().any(|start| invocation.args.iter().any(|word| word.starts_with(start)));
        self.seen.lock().unwrap().push(invocation);
        Ok(Finished { code: Some(if reached { 0 } else { 128 }), stdout: if reached { LISTED.as_bytes().to_vec() } else { Vec::new() }, stderr: Vec::new() })
    }

    fn inherited(&self) -> &BTreeMap<OsString, OsString> {
        &self.inherited
    }
}

fn answering(isolated: &Isolated, reaching: &[&'static str]) -> Answering {
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    Answering { inherited: isolated.sandbox().env().os_variables().clone(), folders, reaching: reaching.to_vec(), seen: Mutex::new(Vec::new()) }
}

fn addresses(runner: &Answering) -> Vec<String> {
    runner.seen.lock().unwrap().iter().map(|invocation| invocation.args.iter().find(|word| word.contains("github.com")).cloned().unwrap_or_default()).collect()
}

#[test]
fn https_is_tried_first_then_ssh_and_the_one_that_listed_leads_next_time() {
    let isolated = Isolated::new("github-branches-order").unwrap();
    let runner = answering(&isolated, &["git@github.com:"]);
    let cloner = GithubCloner::new(&runner, Some(GithubToken::new("fake-token-for-tests".into())));
    let listed = Some(vec!["security/auto-clean".to_string(), "security/auto-clean-main".to_string()]);
    assert_eq!(cloner.branches_starting(SLUG, "security/auto-clean"), listed);
    assert_eq!(cloner.branches_starting(SLUG, "security/auto-clean"), listed);
    assert_eq!(addresses(&runner), ["https://github.com/your-org/your-repo.git", "git@github.com:your-org/your-repo.git", "git@github.com:your-org/your-repo.git"]);
    let first = &runner.seen.lock().unwrap()[0];
    assert!(first.args.iter().any(|word| word == "ls-remote") && first.args.iter().any(|word| word == "security/auto-clean*"), "{:?}", first.args);
}

#[test]
fn a_repository_https_reaches_is_listed_once_and_one_no_transport_reaches_gives_none() {
    let isolated = Isolated::new("github-branches-https").unwrap();
    let runner = answering(&isolated, &["https://github.com/"]);
    assert!(GithubCloner::new(&runner, None).branches_starting(SLUG, "security/auto-clean").is_some());
    assert_eq!(addresses(&runner), ["https://github.com/your-org/your-repo.git"]);
    let unreached = answering(&isolated, &[]);
    assert_eq!(GithubCloner::new(&unreached, None).branches_starting(SLUG, "security/auto-clean"), None);
    assert_eq!(addresses(&unreached).len(), 2);
}
