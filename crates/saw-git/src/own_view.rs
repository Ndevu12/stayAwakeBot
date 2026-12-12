//! Asks git about the objects a repository holds, never a view configured over them.

use std::collections::BTreeMap;
use std::path::Path;

use saw_utils::program_text::decoded_text;

use saw_platform::programs::Finished;
use crate::{Context, Git, Pass, Request};

const INHERITED_LOCATION: &[&str] = &[
    "GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_INDEX_FILE", "GIT_NAMESPACE",
];

/// Build the environment a query of a repository's own objects runs in. Takes the inherited
/// environment. Returns it without the variables that relocate a repository, and with git's
/// terminal prompt off.
pub fn own_env(inherited: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut env: BTreeMap<String, String> =
        inherited.iter().filter(|(key, _)| !INHERITED_LOCATION.contains(&key.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect();
    env.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
    env
}

/// One repository whose own objects git is asked about, the git that answers and the pass it runs
/// in.
#[derive(Debug, Clone, Copy)]
pub struct OwnView<'a> {
    pub repo: &'a Path,
    pub git: &'a Git,
    pub pass: Option<&'a Pass>,
}

impl<'a> OwnView<'a> {
    /// Name a repository to ask about. Takes the git handle, the pass the questions run in (None for
    /// none) and the repository's folder. Returns the view.
    pub fn new(git: &'a Git, pass: Option<&'a Pass>, repo: &'a Path) -> OwnView<'a> {
        OwnView { repo, git, pass }
    }

    /// Run one untrusted request in this repository. Takes the request. Returns what git did, or
    /// None when git could not run or was refused.
    fn finished(&self, request: &Request) -> Option<Finished> {
        let answer = match self.pass {
            Some(pass) => self.git.run_in(pass, request),
            None => self.git.run(request),
        };
        answer.ok()
    }

    runner_visibility! {
        /// Ask git about the objects the repository holds, as main's `own_view` does. Takes the
        /// arguments and any variables to add to the environment. Returns what git did, whatever its
        /// exit code, or None when it could not run.
        fn run(&self, args: &[&str], extra_env: &BTreeMap<String, String>) -> Option<Finished> {
            let mut env = own_env(&self.git.inherited);
            env.extend(extra_env.iter().map(|(k, v)| (k.clone(), v.clone())));
            let mut request = Request::new(Context::Untrusted, Some(self.repo), args);
            request.env = Some(&env);
            self.finished(&request)
        }
    }

    runner_visibility! {
        /// Ask git about the objects the repository holds, feeding it bytes, as main's `own_view_fed`
        /// does. Takes the arguments and the bytes to write. Returns the raw output, or None when git
        /// did not run or exit with 0.
        fn fed(&self, args: &[&str], stdin: Vec<u8>) -> Option<Vec<u8>> {
            let env = own_env(&self.git.inherited);
            let mut request = Request::new(Context::Untrusted, Some(self.repo), args);
            request.env = Some(&env);
            request.stdin = Some(stdin);
            self.finished(&request).filter(Finished::succeeded).map(|done| done.stdout)
        }
    }

    runner_visibility! {
        /// Run one read-only command in the repository, as main's `run` does under its untrusted
        /// context. Takes the arguments and the bytes to write, None for none. Returns what git did, or
        /// None when it could not run.
        fn untrusted(&self, args: &[&str], stdin: Option<Vec<u8>>) -> Option<Finished> {
            let mut request = Request::new(Context::Untrusted, Some(self.repo), args);
            request.stdin = stdin;
            self.finished(&request)
        }
    }

    runner_visibility! {
        /// Run one read-only command that must succeed, as main's `answer` does. Takes the arguments.
        /// Returns its output read as text, or None when git could not answer.
        fn answer(&self, args: &[&str]) -> Option<String> {
            self.untrusted(args, None).filter(Finished::succeeded).map(|done| decoded_text(&done.stdout))
        }
    }
}
