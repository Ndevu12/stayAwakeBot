//! Asks git about the objects a repository holds, never a view configured over them.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;

use saw_utils::program_text::decoded_text;

use saw_platform::programs::Finished;
use crate::{Call, Git, Pass, Request};

const INHERITED_LOCATION: &[&str] = &[
    "GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_INDEX_FILE", "GIT_NAMESPACE",
];

/// Build the environment a query of a repository's own objects runs in. Takes the inherited
/// environment. Returns it without the variables that relocate a repository, and with git's
/// terminal prompt off.
pub fn own_env(inherited: &BTreeMap<OsString, OsString>) -> BTreeMap<OsString, OsString> {
    let mut env: BTreeMap<OsString, OsString> = inherited
        .iter()
        .filter(|(key, _)| !key.to_str().is_some_and(|key| INHERITED_LOCATION.contains(&key)))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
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

    /// Make a call about the objects the repository holds, with variables added to the environment.
    pub(crate) fn run(&self, call: Call, extra_env: &BTreeMap<String, String>) -> Option<Finished> {
        let mut env = own_env(&self.git.inherited);
        env.extend(extra_env.iter().map(|(k, v)| (OsString::from(k), OsString::from(v))));
        let mut request = Request::new(Some(self.repo), call);
        request.env = Some(&env);
        self.finished(&request)
    }

    /// Read the output of a call about the objects the repository holds, fed some bytes.
    pub(crate) fn fed(&self, call: Call, stdin: Vec<u8>) -> Option<Vec<u8>> {
        let env = own_env(&self.git.inherited);
        let mut request = Request::new(Some(self.repo), call);
        request.env = Some(&env);
        request.stdin = Some(stdin);
        self.finished(&request).filter(Finished::succeeded).map(|done| done.stdout)
    }

    /// Make one call against one git folder, or the repository's own for None.
    pub(crate) fn untrusted_in(&self, git_dir: Option<&Path>, call: Call, stdin: Option<Vec<u8>>) -> Option<Finished> {
        let mut request = Request::new(Some(self.repo), call);
        request.git_dir = git_dir;
        request.stdin = stdin;
        self.finished(&request)
    }

    /// Read the text of one call that must succeed.
    pub(crate) fn answer(&self, call: Call) -> Option<String> {
        self.answer_in(None, call)
    }

    /// Read the output of one call that must succeed against one git folder.
    pub(crate) fn answer_in(&self, git_dir: Option<&Path>, call: Call) -> Option<String> {
        self.untrusted_in(git_dir, call, None).filter(Finished::succeeded).map(|done| decoded_text(&done.stdout))
    }
}
