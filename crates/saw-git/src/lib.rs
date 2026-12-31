//! Everything asked of git: running it, reading repositories, their history and settings, and
//! judging what a merge brought in.

pub mod attributes;
pub mod blob_copies;
pub mod blob_ids;
pub mod branch_deletion;
pub mod calls;
pub mod changes_since;
pub mod command_typing;
pub mod commit_identity;
pub mod contexts;
pub mod evidence_repository;
pub mod exec_paths;
pub mod exec_surface;
pub mod folder_guard;
pub mod git_dir_pointers;
pub mod global_settings;
pub mod global_settings_writes;
pub mod governed;
pub mod handed_over;
pub mod history;
pub mod history_tips;
pub mod holds_a_file;
pub mod hook_folders;
pub mod hook_managers;
pub mod hook_scripts;
pub mod hook_settings;
pub mod inside_a_repository;
pub mod lfs;
pub mod merge;
pub mod mirror_recovery;
pub mod naming;
pub mod notice;
pub mod object_batch;
pub mod objects_apart;
pub mod operator_scopes;
pub mod operator_settings;
pub mod origin;
pub mod own_view;
pub mod owned_repository;
pub mod remote;
pub mod repository_queries;
pub mod saw_settings;
pub mod settings_file_edits;
pub mod setting_keys;
pub mod settled_paths;
pub mod program;
pub mod pushed;
pub mod stall_record;
pub mod stored;
pub mod streaming;
pub mod submodules;
pub mod system_places;
pub mod tracked_content;
pub mod transfer;
pub mod unchecked_path;
pub mod waiting;
pub mod went_in;
pub mod working_tree;
pub mod working_tree_top;
pub mod write;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

pub use calls::Call;
use calls::{Arguments, Settings};
pub use contexts::Context;
use handed_over::{HANDED_OVER_TO, handing_over_from_saw};
pub use notice::Notice;
pub use program::{REAL_GIT_SETTING, is_a_script, is_standin, real_git, real_program};
pub use stall_record::stalls_recorded;
use unchecked_path::leave_out_checking_folders;

use saw_platform::deadline::Deadline;
use saw_platform::own_search_path::with_program_path;
use saw_platform::programs::{self, Finished, Invocation, RunError};

pub const LOCAL_TIMEOUT: Duration = Duration::from_secs(60);
pub const NETWORK_TIMEOUT: Duration = Duration::from_secs(180);

const NO_DIFF_PROGRAMS: &[&str] = &["--no-textconv", "--no-ext-diff", "--submodule=short"];
const DIFF_SUBCOMMANDS: &[&str] = &["diff", "diff-tree", "log", "show"];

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
    /// git was not run: PATH holds none, or only a git stand-in.
    NoGit,
}

impl std::fmt::Display for GitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GitError::Refused(message) => write!(f, "{message}"),
            GitError::NotRun(error) => write!(f, "git {error}"),
            GitError::Failed(done) => write!(f, "git exited with {:?}", done.code),
            GitError::WouldWait(repo) => write!(f, "every git command would wait on the configuration of {}", repo.display()),
            GitError::NoGit => write!(f, "no git was found on PATH, so saw ran no git command. Install git, then run this again; a git stand-in does not count."),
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

/// The folders git runs with: a hooks folder without hooks, and a folder outside any repository.
#[derive(Debug, Clone)]
pub struct Folders {
    pub empty_hooks: PathBuf,
    pub neutral: PathBuf,
}

impl Folders {
    /// Name the places of the operating system that serve as both.
    pub fn of_the_system() -> Folders {
        Folders { empty_hooks: system_places::no_hooks_place(), neutral: system_places::outside_every_repository() }
    }
}

/// One git command to run.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    pub call: Call,
    pub repo: Option<&'a Path>,
    /// Paths written after the call's `--`, each in the bytes git stores.
    pub paths: Vec<Vec<u8>>,
    /// The file `git config --file` reads, in the operating system's own form: a path that is
    /// not UTF-8 reaches git unchanged. Only `git config` takes one.
    pub settings_file: Option<&'a Path>,
    /// The folder `--git-dir` names, byte for byte, given whole inside a repository.
    pub git_dir: Option<&'a Path>,
    /// Whether the folder git runs in is the working tree, whatever tree the settings of the named git folder name.
    pub in_its_working_tree: bool,
    /// The whole environment the caller gives, or `None` to use the one saw inherited.
    pub env: Option<&'a BTreeMap<OsString, OsString>>,
    /// Who a call that makes a commit names in it, empty when git decides.
    pub identity: commit_identity::CommitIdentity,
    pub operator_repository_variables: Option<&'a BTreeMap<OsString, OsString>>,
    /// The options the operator's command names its repository with, given before the subcommand.
    pub command_location_options: Vec<String>,
    /// The settings saw gives a call that takes them, read after every other setting.
    pub saw_settings: Option<&'a saw_settings::SawSettings>,
    /// The options before the subcommand of a command the operator typed, which a replay gives git.
    pub typed_options: Vec<String>,
    /// The `-c` signing settings a call that makes a commit gives before its subcommand.
    pub commit_signing: Vec<String>,
    pub stdin: Option<Vec<u8>>,
    pub timeout: Duration,
    /// The folder git writes the objects of an index read to, and the repository's object folder it reads beside it.
    pub object_folders: Option<objects_apart::ObjectFolders<'a>>,
}

impl<'a> Request<'a> {
    /// Make a request to make a registered call in a repository or none.
    pub fn new(repo: Option<&'a Path>, call: Call) -> Self {
        Request { call, repo, paths: Vec::new(), settings_file: None, git_dir: None, in_its_working_tree: false, env: None, identity: Vec::new(), operator_repository_variables: None, command_location_options: Vec::new(), saw_settings: None, typed_options: Vec::new(), commit_signing: Vec::new(), stdin: None, timeout: LOCAL_TIMEOUT, object_folders: None }
    }
}

/// The refusal of a git command saw does not run under a context.
pub(crate) fn refusal(context: Context, shown: &str, why: &str) -> GitError {
    GitError::Refused(format!("saw refused to run git {shown} as {}: {why}", context.name()))
}

/// Prepare one request to run with the git program or none, saw's folders and the inherited environment.
pub fn prepare(request: &Request, git: Option<&Path>, folders: &Folders, inherited: &BTreeMap<OsString, OsString>) -> Result<Invocation, GitError> {
    let shape = request.call.shape();
    let context = shape.context();
    let refuse = |why: &str| Err(refusal(context, &request.call.shown(), why));
    if request.repo.is_some_and(|repo| repo.as_os_str().is_empty()) {
        return refuse("the repository path is empty");
    }
    match (context.place(), request.repo) {
        (contexts::Where::NoRepository, Some(_)) => {
            return refuse("runs outside any repository, so a repository's configuration is never read");
        }
        (contexts::Where::OwnedOrNone, Some(repo)) if !is_owned(repo) => {
            return refuse(&format!("{} is not a repository this run created", repo.display()));
        }
        _ => {}
    }
    let set = contexts::variables_a_caller_sets(inherited, request.env, request.operator_repository_variables);
    if context.place() == contexts::Where::NoRepository {
        if let Some(name) = contexts::refused_outside_a_repository(&set) {
            return refuse(&format!("runs outside any repository, so {} may not be set", name.to_string_lossy()));
        }
        if let Some(name) = contexts::variables_a_caller_drops(inherited, request.env).first() {
            return refuse(&format!("runs outside any repository, so {} may not be dropped", name.to_string_lossy()));
        }
    }
    if set.iter().any(|name| name == contexts::PROGRAM_FOLDER_VARIABLE) {
        return refuse(&format!("a caller may not set {}", contexts::PROGRAM_FOLDER_VARIABLE));
    }
    if !request.paths.is_empty() && !shape.takes_paths() {
        return refuse("paths are given only after `--`");
    }
    let arguments = match request.call.arguments() {
        Ok(arguments) => arguments,
        Err(why) => return refuse(&why),
    };
    if let Some(why) = request.stdin.as_deref().and_then(|fed| shape.feed().refusal(fed)) {
        return refuse(&why);
    }
    if request.settings_file.is_some() && !shape.reads_a_settings_file() {
        return refuse("the call reads no named settings file");
    }
    if request.settings_file.is_none() && shape.reads_a_settings_file() {
        return refuse("the call reads a settings file the caller did not name");
    }
    if request.settings_file.is_some() && request.repo.is_some() {
        return refuse("a settings file is read only outside any repository");
    }
    if request.settings_file.is_some_and(|file| !file.is_absolute()) {
        return refuse("a settings file is named by its whole path");
    }
    if request.saw_settings.is_some() && !shape.takes_saw_settings() {
        return refuse("the call takes no settings from saw");
    }
    if shape.reads_the_index() && request.object_folders.is_none() {
        return refuse(&format!("`git {}` reads the index without a folder of saw's own for the objects git makes", shape.subcommand()));
    }
    if shape.needs_a_private_index() && !request.env.is_some_and(|env| env.get(std::ffi::OsStr::new("GIT_INDEX_FILE")).is_some_and(|index| !index.is_empty())) {
        return refuse(&format!("`git {}` outside a private GIT_INDEX_FILE touches the operator's index", shape.subcommand()));
    }
    if !request.command_location_options.is_empty() && !shape.names_the_commands_repository() {
        return refuse("the call names no repository of the operator's command");
    }
    if let Some(why) = calls::location_options::refusal(&request.command_location_options) {
        return refuse(why);
    }
    if !request.typed_options.is_empty() && !shape.replays_a_typed_command() {
        return refuse("the call replays no command the operator typed");
    }
    if let Some(why) = calls::typed_options::refusal(&request.typed_options) {
        return refuse(&why);
    }
    if !request.commit_signing.is_empty() && !shape.signs_its_commit() {
        return refuse("the call signs no commit");
    }
    if let Some(why) = calls::signing_options::refusal(&request.commit_signing) {
        return refuse(why);
    }
    if request.git_dir.is_some() && !shape.takes_a_git_dir() {
        return refuse("the call names no other git folder");
    }
    if request.git_dir.is_some_and(|folder| request.repo.is_none() || !folder.is_absolute()) {
        return refuse("a git folder is named by its whole path, inside a repository");
    }
    let Some(git) = git else { return Err(GitError::NoGit) };
    let mut leading_args = Vec::new();
    if let Some(repo) = request.repo {
        leading_args.extend([OsString::from("-C"), repo.as_os_str().to_os_string()]);
    }
    if matches!(shape.settings(), Settings::Hardened | Settings::HardenedWithOperatorSettings) {
        leading_args.extend(contexts::config_prefix(context, &folders.empty_hooks));
    }
    leading_args.extend(request.command_location_options.iter().map(OsString::from));
    leading_args.extend(request.typed_options.iter().map(OsString::from));
    leading_args.extend(request.commit_signing.iter().map(OsString::from));
    if let Some(folder) = request.git_dir {
        let mut option = OsString::from("--git-dir=");
        option.push(folder.as_os_str());
        leading_args.push(option);
        leading_args.extend(request.in_its_working_tree.then(|| OsString::from("--work-tree=.")));
    }
    let Arguments { globals: mut args, subcommand, mut words } = arguments;
    if matches!(context, Context::Untrusted | Context::SawOwned) && DIFF_SUBCOMMANDS.contains(&subcommand.as_str()) {
        words.splice(0..0, NO_DIFF_PROGRAMS.iter().map(|a| a.as_bytes().to_vec()));
    }
    args.push(subcommand);
    let (text_words, byte_words) = text_then_bytes(words);
    let mut trailing: Vec<OsString> = byte_words.into_iter().chain(request.paths.iter().map(|path| os_path(path))).collect();
    match request.settings_file {
        Some(file) => {
            args.push("--file".to_string());
            trailing = std::iter::once(file.as_os_str().to_os_string()).chain(text_words.into_iter().map(Into::into)).chain(trailing).collect();
        }
        None => args.extend(text_words),
    }
    let scopes = matches!(shape.settings(), Settings::ReadsSettings | Settings::HardenedWithOperatorSettings).then_some(true);
    let neutral = request.repo.is_none().then_some(folders.neutral.as_path());
    let mut env = contexts::child_env(context, inherited, request.env, request.operator_repository_variables, scopes, neutral);
    if shape.settings() == Settings::OperatorEnvironment {
        env.extend(contexts::environment_settings_variables(request.env.unwrap_or(inherited)));
    }
    env.extend(request.identity.iter().map(|(variable, value)| ((*variable).into(), value.clone())));
    if let Some(settings) = request.saw_settings {
        settings.append_to(&mut env);
    }
    if let Some(object_folders) = request.object_folders {
        object_folders.add_to(&mut env);
    }
    if let Some(scripts) = handing_over_from_saw(git, &env) {
        env.insert(HANDED_OVER_TO.into(), scripts);
    }
    leave_out_checking_folders(&mut env);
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

/// Split a call's words into the text before the first word that is not UTF-8 and the operating system's form of the rest.
fn text_then_bytes(words: Vec<Vec<u8>>) -> (Vec<String>, Vec<OsString>) {
    let mut text = Vec::new();
    let mut words = words.into_iter();
    while let Some(word) = words.next() {
        match String::from_utf8(word) {
            Ok(word) => text.push(word),
            Err(not_text) => return (text, std::iter::once(not_text.into_bytes()).chain(words).map(|word| os_path(&word)).collect()),
        }
    }
    (text, Vec::new())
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
pub(crate) fn run_until(request: &Request, git: Option<&Path>, folders: &Folders, inherited: &BTreeMap<OsString, OsString>, deadline: Deadline) -> Result<Finished, GitError> {
    if request.call.shape().reads_the_index() && request.object_folders.is_none() {
        return match objects_apart::ObjectsApart::for_request(request, git, folders, inherited, deadline)? {
            objects_apart::Prepared::Apart(apart) => run_until(&Request { object_folders: Some(apart.folders()), ..request.clone() }, git, folders, inherited, deadline),
            objects_apart::Prepared::Unopened(answer) => Ok(answer),
        };
    }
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
        Git { program: real_git(&with_program_path(&inherited, &[])), folders, inherited, deadline: Deadline::none() }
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
            if pass.would_wait(self, repo) {
                let sub = request.call.first_word();
                pass.record(format!("git {sub} was not run: every git command would wait on the configuration of {}", repo.display()));
                return Err(GitError::WouldWait(repo.to_path_buf()));
            }
        }
        let answer = self.run(request);
        if let Err(GitError::NotRun(RunError::TimedOut(limit))) = &answer {
            let sub = request.call.first_word();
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

/// Split `-z` output into its records. Takes the output. Returns the records.
pub fn records(output: &[u8]) -> Vec<&[u8]> {
    let mut parts: Vec<&[u8]> = output.split(|byte| *byte == 0).collect();
    if parts.last().is_some_and(|last| last.is_empty()) {
        parts.pop();
    }
    parts
}
