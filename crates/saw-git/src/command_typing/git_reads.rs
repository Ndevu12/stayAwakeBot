//! Runs the git reads made for an operator's command, each a registered call under saw's rules for
//! every git command, several at once, each answered once.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use saw_platform::env::environment_key;
use saw_platform::programs::RunError;

use crate::calls::{self, Call as Registered};
use crate::{Folders, Git as Runner, GitError, Request};

const NO_FOLDER_YET: &str = "/nonexistent/saw-no-hooks";

/// Whether a read only reports settings, which git answers from the operator's own scopes too, or
/// reads the repository, which it answers without them and with every program-running setting off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    ReadsSettings,
    ReadsTheRepository,
}

/// One git read the guard makes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Call {
    /// Where git runs, or None to run it outside every repository.
    pub place: Option<PathBuf>,
    /// The options the operator's command names its repository with.
    pub location_options: Vec<String>,
    /// The subcommand and its words.
    pub args: Vec<String>,
    /// The one settings file git reads, outside every repository.
    pub settings_file: Option<PathBuf>,
    pub kind: Kind,
    /// Variables the command itself names, kept as given.
    pub named: Vec<(String, String)>,
}

impl Call {
    /// Build a read of settings at a place, or outside every repository.
    pub fn settings(place: Option<&Path>, args: &[&str]) -> Call {
        Call { place: place.map(Path::to_path_buf), location_options: Vec::new(), args: owned(args), settings_file: None, kind: Kind::ReadsSettings, named: Vec::new() }
    }

    /// Build a read of one settings file, without the files it includes.
    pub fn settings_file(file: &Path) -> Call {
        Call { settings_file: Some(file.to_path_buf()), ..Call::settings(None, &["config", "--no-includes", "--list", "-z"]) }
    }

    /// Build a read of the repository at a place.
    pub fn repository(place: &Path, args: &[&str]) -> Call {
        Call { place: Some(place.to_path_buf()), location_options: Vec::new(), args: owned(args), settings_file: None, kind: Kind::ReadsTheRepository, named: Vec::new() }
    }
}

fn owned(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| arg.to_string()).collect()
}

/// What git answered: its exit code, None when it did not run or did not finish, and its output.
#[derive(Debug, Clone, Default)]
pub struct Answer {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
}

impl Answer {
    /// Give the output of a command that succeeded, or None.
    pub fn succeeded(&self) -> Option<&[u8]> {
        (self.code == Some(0)).then_some(self.stdout.as_slice())
    }

    /// Give the output as text, or empty when the command did not succeed.
    pub fn text(&self) -> String {
        self.succeeded().map(|out| String::from_utf8_lossy(out).into_owned()).unwrap_or_default()
    }
}

/// The operator's git, found on the command's PATH, each read answered once.
pub struct Git {
    inherited: BTreeMap<OsString, OsString>,
    program: Option<PathBuf>,
    no_hooks: RefCell<PathBuf>,
    answers: RefCell<HashMap<Call, Answer>>,
    stalled: RefCell<Option<String>>,
}

impl Git {
    /// Build the runner for the environment git runs in.
    pub fn new(inherited: &HashMap<String, String>) -> Git {
        let inherited = inherited.iter().map(|(name, value)| (environment_key(name.as_ref()), OsString::from(value))).collect();
        Git { inherited, program: None, no_hooks: RefCell::new(PathBuf::from(NO_FOLDER_YET)), answers: RefCell::default(), stalled: RefCell::default() }
    }

    /// Run each read with this git in place of the first one on PATH.
    pub fn running(self, program: &Path) -> Git {
        Git { program: Some(program.to_path_buf()), ..self }
    }

    /// Give saw's empty hooks folder, which every read runs from or names as its hooks folder.
    pub fn use_no_hooks_folder(&self, folder: &Path) {
        *self.no_hooks.borrow_mut() = folder.to_path_buf();
    }

    /// Name the first read that did not finish in time, if any.
    pub fn stalled(&self) -> Option<String> {
        self.stalled.borrow().clone()
    }

    /// Answer one read, running it when it has not run yet.
    pub fn answer(&self, call: &Call) -> Answer {
        self.run_all(std::slice::from_ref(call));
        self.answers.borrow().get(call).cloned().unwrap_or_default()
    }

    /// Run every read not yet answered, all at once.
    pub fn run_all(&self, calls: &[Call]) {
        let mut pending: Vec<&Call> = calls.iter().filter(|call| !self.answers.borrow().contains_key(*call)).collect();
        pending.dedup();
        if pending.is_empty() {
            return;
        }
        let no_hooks = self.no_hooks.borrow().clone();
        let mut runner = Runner::new(Folders { empty_hooks: no_hooks.clone(), neutral: no_hooks }, self.inherited.clone());
        if let Some(program) = &self.program {
            runner.program = Some(program.clone());
        }
        let finished: Vec<(Call, Answer, Option<String>)> = std::thread::scope(|scope| {
            let running: Vec<_> = pending.iter().map(|call| {
                let runner = &runner;
                scope.spawn(move || {
                    let (answer, stalled) = run_one(runner, call);
                    ((*call).clone(), answer, stalled)
                })
            }).collect();
            running.into_iter().filter_map(|each| each.join().ok()).collect()
        });
        for (call, answer, stalled) in finished {
            if stalled.is_some() && self.stalled.borrow().is_none() {
                *self.stalled.borrow_mut() = stalled;
            }
            self.answers.borrow_mut().insert(call, answer);
        }
    }
}

/// Answers one git read.
pub trait AnswersReads {
    /// Answer one read.
    fn answer_read(&self, call: &Call) -> Answer;
}

impl AnswersReads for Git {
    fn answer_read(&self, call: &Call) -> Answer {
        self.answer(call)
    }
}

impl AnswersReads for Runner {
    fn answer_read(&self, call: &Call) -> Answer {
        run_one(self, call).0
    }
}

/// Run one read through its registered call, giving its answer and, for a read that did not finish
/// in time, the line that names it.
fn run_one(runner: &Runner, call: &Call) -> (Answer, Option<String>) {
    let Some(registered) = registered(call) else { return (Answer::default(), None) };
    let named: BTreeMap<OsString, OsString> = call.named.iter().map(|(name, value)| (OsString::from(name), OsString::from(value))).collect();
    let mut request = Request::new(call.place.as_deref(), registered);
    request.settings_file = call.settings_file.as_deref();
    request.operator_repository_variables = (!named.is_empty()).then_some(&named);
    request.command_location_options = call.location_options.clone();
    match runner.run(&request) {
        Ok(done) => (Answer { code: done.code, stdout: done.stdout }, None),
        Err(GitError::NotRun(RunError::TimedOut(limit))) => {
            let sub = request.call.first_word();
            (Answer::default(), Some(format!("git {sub} did not answer within {}s", limit.as_secs())))
        }
        Err(_) => (Answer::default(), None),
    }
}

/// Find the registered call a read's words make.
fn registered(read: &Call) -> Option<Registered> {
    let words: Vec<&str> = read.args.iter().map(String::as_str).collect();
    let call = match words.as_slice() {
        ["config", "--no-includes", "--list", "-z"] => calls::CONFIG_FILE_LIST.call(),
        ["config", "--get", name] => calls::CONFIG_ALIAS.with(&[name.strip_prefix("alias.")?]),
        ["config", "--list", "--show-origin", "--show-scope", "-z"] => calls::CONFIG_LIST_WITH_SCOPES.call(),
        ["config", "--list", "--show-scope", "--show-origin", "-z"] => calls::CONFIG_LIST_WITH_SCOPES_OF_A_COMMAND.call(),
        ["config", "--list", "--show-origin", "--show-scope", "--name-only", "-z"] => calls::CONFIG_LIST_NAMES_WITH_SCOPES.call(),
        ["config", "--type=path", "--show-scope", "-z", "--get-all", "core.hookspath"] => calls::CONFIG_HOOKS_PATHS_WITH_SCOPES.call(),
        ["config", "--type=path", "--get-all", "core.hookspath"] => calls::CONFIG_HOOKS_PATHS.call(),
        ["config", "--get-regexp", pattern] => calls::CONFIG_MATCHING.with(&[pattern]),
        ["rev-parse", "--is-bare-repository", "--show-toplevel"] => calls::REV_PARSE_IS_BARE_AND_TOP_LEVEL.call(),
        ["rev-parse", "--is-bare-repository"] => calls::REV_PARSE_IS_BARE.call(),
        ["rev-parse", "--show-toplevel", "--show-prefix"] => calls::REV_PARSE_TREE_OF_A_COMMAND.call(),
        ["rev-parse", "--path-format=absolute", "--git-path", "hooks"] => calls::REV_PARSE_HOOKS_FOLDER_OF_A_COMMAND.call(),
        ["rev-parse", "--path-format=absolute", "--absolute-git-dir"] => calls::REV_PARSE_ABSOLUTE_GIT_DIR.call(),
        ["rev-parse", rest @ ..] if rest.len() == 11 => calls::REV_PARSE_REPOSITORY_AND_TREE_OF_A_COMMAND.call(),
        ["rev-parse", rest @ ..] if rest.len() == 9 => calls::REV_PARSE_REPOSITORY_OF_A_COMMAND.call(),
        ["ls-files", "--stage", "-z"] => calls::LS_FILES_STAGE.call(),
        ["symbolic-ref", "--short", "-q", "HEAD"] => calls::SYMBOLIC_REF_BRANCH.call(),
        ["for-each-ref", "--format=%(push:remotename)", reference] => calls::FOR_EACH_REF_PUSH_REMOTE.with(&[reference.strip_prefix("refs/heads/")?]),
        ["for-each-ref", "--format=%(upstream:remotename)", reference] => calls::FOR_EACH_REF_UPSTREAM_REMOTE.with(&[reference.strip_prefix("refs/heads/")?]),
        ["remote", "get-url", "--push", "--all", repository] => calls::REMOTE_PUSH_ADDRESSES.with(&[repository]),
        ["ls-remote", "--get-url", repository] => calls::LS_REMOTE_ADDRESS.with(&[repository]),
        _ => return None,
    };
    let written = call.arguments().ok()?;
    let same = written.all().iter().filter(|word| *word != "--").eq(read.args.iter());
    same.then_some(call)
}
