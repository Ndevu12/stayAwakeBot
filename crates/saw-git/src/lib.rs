//! Everything asked of git: running it, reading repositories, their history and settings, and
//! judging what a merge brought in.

pub mod allowlist;
pub mod attributes;
pub mod blob_copies;
pub mod blob_ids;
pub mod contexts;
pub mod exec_paths;
pub mod exec_surface;
pub mod git_dir_pointers;
pub mod global_settings;
pub mod history;
pub mod history_tips;
pub mod hook_scripts;
pub mod inside_a_repository;
pub mod lfs;
pub mod merge;
pub mod notice;
pub mod object_batch;
pub mod operator_scopes;
pub mod operator_settings;
pub mod own_view;
pub mod owned_repository;
pub mod repository_queries;
pub mod settled_paths;
pub mod program;
pub mod stall_record;
pub mod stored;
pub mod streaming;
pub mod transfer;
pub mod waiting;
pub mod went_in;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

pub use contexts::Context;
pub use notice::Notice;
pub use program::{is_standin, real_git};
pub use stall_record::stalls_recorded;

use saw_platform::deadline::Deadline;
use saw_platform::env::environment_key;
use saw_platform::programs::{self, Finished, Invocation, RunError};

pub const LOCAL_TIMEOUT: Duration = Duration::from_secs(60);
pub const NETWORK_TIMEOUT: Duration = Duration::from_secs(180);

const NO_DIFF_DRIVERS: &[&str] = &["--no-textconv", "--no-ext-diff"];

/// Why git gave no answer.
#[derive(Debug)]
pub enum GitError {
    /// saw refused to run the command under its context.
    Refused(String),
    /// git could not run, or did not finish in time.
    NotRun(RunError),
    /// git ran and failed.
    Failed(Finished),
    /// git was not run: every git command in this repository would wait on its configuration.
    WouldWait(PathBuf),
    /// git was not run: PATH holds no git apart from a git stand-in.
    NoGit,
}

impl std::fmt::Display for GitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GitError::Refused(message) => write!(f, "{message}"),
            GitError::NotRun(error) => write!(f, "git {error}"),
            GitError::Failed(done) => write!(f, "git exited with {:?}", done.code),
            GitError::WouldWait(repo) => write!(f, "every git command would wait on the configuration of {}", repo.display()),
            GitError::NoGit => write!(f, "no git was found on PATH apart from a git stand-in, so saw ran no git command."),
        }
    }
}

impl std::error::Error for GitError {}

fn owned() -> &'static Mutex<HashSet<PathBuf>> {
    static OWNED: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    OWNED.get_or_init(Default::default)
}

fn key(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Record `path` as a repository this process created. Takes the path.
pub fn own(path: &Path) {
    owned().lock().expect("the owned set is never poisoned").insert(key(path));
}

/// Forget `path` as a repository this process created. Takes the path.
pub fn disown(path: &Path) {
    owned().lock().expect("the owned set is never poisoned").remove(&key(path));
}

/// Return whether `path` is a repository this process created. Takes the path.
pub fn is_owned(path: &Path) -> bool {
    owned().lock().expect("the owned set is never poisoned").contains(&key(path))
}

/// saw's own folders git runs with: an empty hooks folder, and a folder outside any repository.
#[derive(Debug, Clone)]
pub struct Folders {
    pub empty_hooks: PathBuf,
    pub neutral: PathBuf,
}

/// One git command to run.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    pub context: Context,
    pub repo: Option<&'a Path>,
    pub args: Vec<String>,
    /// Paths written after the arguments as the bytes git stores them, so a name that is not UTF-8
    /// is named byte for byte. The arguments must end with `--`, so git reads each as a path.
    pub paths: Vec<Vec<u8>>,
    /// The file `git config --file` reads, in the operating system's own form: a path that is
    /// not UTF-8 reaches git unchanged. Only `git config` takes one.
    pub settings_file: Option<&'a Path>,
    /// The folder `--git-dir` names, byte for byte, given whole inside a repository.
    pub git_dir: Option<&'a Path>,
    /// The line `git log -L` follows, its path the bytes git stores.
    pub followed_line: Option<FollowedLine<'a>>,
    /// The whole environment the caller gives, or `None` to use the one saw inherited.
    pub env: Option<&'a BTreeMap<OsString, OsString>>,
    pub operator_repository_variables: Option<&'a BTreeMap<OsString, OsString>>,
    pub stdin: Option<Vec<u8>>,
    pub timeout: Duration,
}

/// One line of one file, its path the bytes git stores.
#[derive(Debug, Clone, Copy)]
pub struct FollowedLine<'a> {
    pub line: u64,
    pub path: &'a [u8],
}

impl<'a> Request<'a> {
    /// Make a request. Takes the context, the repository or none, and the arguments. Returns the request.
    pub fn new(context: Context, repo: Option<&'a Path>, args: &[&str]) -> Self {
        Request { context, repo, args: args.iter().map(|a| a.to_string()).collect(), paths: Vec::new(), settings_file: None, git_dir: None, followed_line: None, env: None, operator_repository_variables: None, stdin: None, timeout: LOCAL_TIMEOUT }
    }
}

/// Prepare one request to run. Takes the request, the git program or none, saw's folders and the
/// inherited environment. Returns the invocation, or why it does not run.
pub fn prepare(request: &Request, git: Option<&Path>, folders: &Folders, inherited: &BTreeMap<OsString, OsString>) -> Result<Invocation, GitError> {
    let shown = request.args.iter().take(3).cloned().collect::<Vec<_>>().join(" ");
    let refuse = |why: String| Err(GitError::Refused(format!("saw refused to run git {shown} as {}: {why}", request.context.name())));
    if request.repo.is_some_and(|repo| repo.as_os_str().is_empty()) {
        return refuse("the repository path is empty".into());
    }
    match (request.context.place(), request.repo) {
        (contexts::Where::NoRepository, Some(_)) => {
            return refuse("runs outside any repository, so a repository's configuration is never read".into());
        }
        (contexts::Where::OwnedOrNone, Some(repo)) if !is_owned(repo) => {
            return refuse(format!("{} is not a repository this run created", repo.display()));
        }
        _ => {}
    }
    let set = contexts::variables_a_caller_sets(inherited, request.env, request.operator_repository_variables);
    if request.context.place() == contexts::Where::NoRepository {
        if let Some(name) = contexts::refused_outside_a_repository(&set) {
            return refuse(format!("runs outside any repository, so {} may not be set", name.to_string_lossy()));
        }
        if let Some(name) = contexts::variables_a_caller_drops(inherited, request.env).first() {
            return refuse(format!("runs outside any repository, so {} may not be dropped", name.to_string_lossy()));
        }
    }
    if set.iter().any(|name| name == contexts::PROGRAM_FOLDER_VARIABLE) {
        return refuse(format!("a caller may not set {}", contexts::PROGRAM_FOLDER_VARIABLE));
    }
    if !request.paths.is_empty() && request.args.last().map(String::as_str) != Some("--") {
        return refuse("paths are given only after `--`".into());
    }
    let private_index = request.env.is_some_and(|env| env.iter().any(|(key, value)| environment_key(key) == "GIT_INDEX_FILE" && !value.is_empty()));
    let verdict = allowlist::judge(request.context, &request.args, private_index);
    if !verdict.refusal.is_empty() {
        return refuse(verdict.refusal);
    }
    let (callers_globals, sub, mut rest) = allowlist::split(&request.args);
    if request.settings_file.is_some() && (sub != "config" || !request.paths.is_empty()) {
        return refuse("a settings file is given only to `git config`, without paths".into());
    }
    if request.settings_file.is_some() && request.repo.is_some() {
        return refuse("a settings file is read only outside any repository".into());
    }
    if request.settings_file.is_some() && verdict.operator_environment {
        return refuse("the operator's settings read takes no settings file".into());
    }
    if request.followed_line.is_some() && (sub != "log" || request.settings_file.is_some()) {
        return refuse("a followed line is given only to `git log`".into());
    }
    if request.settings_file.is_some_and(|file| !file.is_absolute()) {
        return refuse("a settings file is named by its whole path".into());
    }
    if request.git_dir.is_some_and(|folder| request.repo.is_none() || !folder.is_absolute()) {
        return refuse("a git folder is named by its whole path, inside a repository".into());
    }
    if matches!(request.context, Context::Untrusted | Context::SawOwned) && allowlist::DIFF_SUBCOMMANDS.contains(&sub.as_str()) {
        rest.splice(0..0, NO_DIFF_DRIVERS.iter().map(|a| a.to_string()));
    }
    let Some(git) = git else { return Err(GitError::NoGit) };
    let mut args = Vec::new();
    let mut leading_args = Vec::new();
    if let Some(repo) = request.repo {
        leading_args.extend([OsString::from("-C"), repo.as_os_str().to_os_string()]);
    }
    if !verdict.reads_configuration && !verdict.operator_environment {
        leading_args.extend(contexts::config_prefix(request.context, &folders.empty_hooks));
    }
    if let Some(folder) = request.git_dir {
        let mut option = OsString::from("--git-dir=");
        option.push(folder.as_os_str());
        leading_args.push(option);
    }
    args.extend(callers_globals);
    args.push(sub);
    let mut trailing: Vec<std::ffi::OsString> = request.paths.iter().map(|path| os_path(path)).collect();
    match request.settings_file {
        Some(file) => {
            args.push("--file".to_string());
            trailing = std::iter::once(file.as_os_str().to_os_string()).chain(rest.into_iter().map(Into::into)).collect();
        }
        None => match request.followed_line {
            Some(followed) => {
                let mut range = format!("{0},{0}:", followed.line).into_bytes();
                range.extend_from_slice(followed.path);
                trailing = [OsString::from("-L"), os_path(&range)].into_iter().chain(rest.into_iter().map(Into::into)).chain(trailing).collect();
            }
            None => args.extend(rest),
        },
    }
    let scopes = verdict.reads_configuration.then_some(true);
    let neutral = request.repo.is_none().then_some(folders.neutral.as_path());
    let mut env = contexts::child_env(request.context, inherited, request.env, request.operator_repository_variables, scopes, neutral);
    if verdict.operator_environment {
        env.extend(contexts::environment_settings_variables(request.env.unwrap_or(inherited)));
    }
    Ok(Invocation {
        program: git.to_path_buf(),
        args,
        paths: trailing,
        env,
        cwd: request.repo.is_none().then(|| folders.neutral.clone()),
        stdin: request.stdin.clone(),
        timeout: request.timeout,
        leading_args,
    })
}

/// Hold a path's bytes as the operating system takes an argument. Takes the bytes. Returns them
/// unchanged where an argument is bytes; on Windows, where an argument is UTF-16, a byte that is not
/// UTF-8 is written as U+FFFD.
#[cfg(unix)]
fn os_path(bytes: &[u8]) -> std::ffi::OsString {
    use std::os::unix::ffi::OsStringExt;
    std::ffi::OsString::from_vec(bytes.to_vec())
}

/// Hold a path's bytes as the operating system takes an argument. Takes the bytes. Returns them
/// unchanged where an argument is bytes; on Windows, where an argument is UTF-16, a byte that is not
/// UTF-8 is written as U+FFFD.
#[cfg(not(unix))]
fn os_path(bytes: &[u8]) -> std::ffi::OsString {
    String::from_utf8_lossy(bytes).into_owned().into()
}

/// Run one git command. Takes the request, the git program or none, saw's folders and the inherited
/// environment. Returns what git did, whatever its exit code, or why it gave no answer.
pub(crate) fn run(request: &Request, git: Option<&Path>, folders: &Folders, inherited: &BTreeMap<OsString, OsString>) -> Result<Finished, GitError> {
    run_until(request, git, folders, inherited, Deadline::none())
}

/// Run one git command, its time limit cut to the time left before a deadline, giving what git did or
/// why it gave no answer.
fn run_until(request: &Request, git: Option<&Path>, folders: &Folders, inherited: &BTreeMap<OsString, OsString>, deadline: Deadline) -> Result<Finished, GitError> {
    let invocation = within_deadline(prepare(request, git, folders, inherited)?, deadline)?;
    programs::run(&invocation).map_err(GitError::NotRun)
}

/// Cut an invocation's time limit to the time left before a deadline, giving a time-out for a
/// deadline already passed.
pub(crate) fn within_deadline(mut invocation: Invocation, deadline: Deadline) -> Result<Invocation, GitError> {
    if deadline.passed() {
        return Err(GitError::NotRun(RunError::TimedOut(Duration::ZERO)));
    }
    invocation.timeout = deadline.capped(invocation.timeout);
    Ok(invocation)
}

/// Run one git command that must succeed. Takes the same as `run`. Returns its standard output, or
/// why there is none.
pub fn output(request: &Request, git: Option<&Path>, folders: &Folders, inherited: &BTreeMap<OsString, OsString>) -> Result<Vec<u8>, GitError> {
    succeeded(run(request, git, folders, inherited))
}

/// Give the standard output of a git command that succeeded, or why there is none.
fn succeeded(answer: Result<Finished, GitError>) -> Result<Vec<u8>, GitError> {
    let done = answer?;
    if done.succeeded() { Ok(done.stdout) } else { Err(GitError::Failed(done)) }
}

/// The git program, none when PATH holds only git stand-ins, saw's folders, the inherited
/// environment and the deadline each command's time limit is cut to.
#[derive(Debug, Clone)]
pub struct Git {
    pub program: Option<PathBuf>,
    pub folders: Folders,
    pub inherited: BTreeMap<OsString, OsString>,
    pub deadline: Deadline,
}

impl Git {
    /// Build the git handle. Takes saw's folders and the inherited environment. Returns the handle,
    /// with the git saw runs found on that environment's PATH and no deadline.
    pub fn new(folders: Folders, inherited: BTreeMap<OsString, OsString>) -> Self {
        Git { program: real_git(&inherited), folders, inherited, deadline: Deadline::none() }
    }

    /// Give the handle a deadline each command's time limit is cut to.
    pub fn until(self, deadline: Deadline) -> Self {
        Git { deadline, ..self }
    }

    /// Run one command. Takes the request. Returns what git did, or why it gave no answer.
    pub fn run(&self, request: &Request) -> Result<Finished, GitError> {
        run_until(request, self.program.as_deref(), &self.folders, &self.inherited, self.deadline)
    }

    /// Run one command that must succeed. Takes the request. Returns its standard output, or why there is none.
    pub fn output(&self, request: &Request) -> Result<Vec<u8>, GitError> {
        succeeded(self.run(request))
    }

    /// Run one command within a pass. Takes the pass and the request. Returns what git did, or why
    /// it gave no answer.
    pub fn run_in(&self, pass: &Pass, request: &Request) -> Result<Finished, GitError> {
        if let Some(repo) = request.repo {
            if !reads_named_configuration_only(request) && pass.would_wait(self, repo) {
                let sub = request.args.first().cloned().unwrap_or_default();
                pass.record(format!("git {sub} was not run: every git command would wait on the configuration of {}", repo.display()));
                return Err(GitError::WouldWait(repo.to_path_buf()));
            }
        }
        let answer = self.run(request);
        if let Err(GitError::NotRun(RunError::TimedOut(limit))) = &answer {
            let sub = request.args.first().cloned().unwrap_or_default();
            pass.record(format!("git {sub} did not answer within {}s", limit.as_secs()));
        }
        answer
    }
}

/// One pass over repositories, and the commands it did not run or that did not answer.
#[derive(Debug, Default)]
pub struct Pass {
    answers: Mutex<HashMap<PathBuf, bool>>,
    stalled: Mutex<Vec<String>>,
}

impl Pass {
    /// Return whether every git command in `repo` would wait. Takes the git handle and the repository.
    pub fn would_wait(&self, git: &Git, repo: &Path) -> bool {
        let key = key(repo);
        if let Some(known) = self.answers.lock().expect("the answers are never poisoned").get(&key) {
            return *known;
        }
        let waits = waiting::config_waits(git, repo);
        self.answers.lock().expect("the answers are never poisoned").insert(key, waits);
        waits
    }

    /// Record a command not run or that did not answer, here and in the recording open on this
    /// thread. Takes the line.
    fn record(&self, line: String) {
        stall_record::keep(&line);
        self.stalled.lock().expect("the record is never poisoned").push(line);
    }

    /// Return what this pass found about each repository it was asked about: whether every git
    /// command there would wait.
    pub fn answers(&self) -> BTreeMap<PathBuf, bool> {
        self.answers.lock().expect("the answers are never poisoned").iter().map(|(k, v)| (k.clone(), *v)).collect()
    }

    /// Return the commands this pass did not run or that did not answer, in order.
    pub fn stalled(&self) -> Vec<String> {
        self.stalled.lock().expect("the record is never poisoned").clone()
    }
}

/// Tell whether a request is a `git config` read of named settings only, run outside any
/// repository: global, system, a named file or a blob. Takes the request. Returns the answer.
pub fn reads_named_configuration_only(request: &Request) -> bool {
    let (_, sub, rest) = allowlist::split(&request.args);
    request.repo.is_none()
        && sub == "config"
        && (request.settings_file.is_some()
            || rest.iter().any(|flag| {
                matches!(flag.as_str(), "--global" | "--system" | "--file" | "-f" | "--blob")
                    || flag.starts_with("--file=")
                    || flag.starts_with("--blob=")
            }))
}

/// Split `-z` output into its records. Takes the output. Returns the records.
pub fn records(output: &[u8]) -> Vec<&[u8]> {
    let mut parts: Vec<&[u8]> = output.split(|byte| *byte == 0).collect();
    if parts.last().is_some_and(|last| last.is_empty()) {
        parts.pop();
    }
    parts
}
