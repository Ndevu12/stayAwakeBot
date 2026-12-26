//! Runs the programs saw calls.

pub mod attached;
pub mod auditors;
pub mod browser;
pub mod folder_asker;
pub mod in_place;
pub mod invocation_shown;
pub mod locale_text;
pub mod notifications;
pub mod one_at_a_time;
pub mod on_path;
pub mod own_program;
pub mod pager;
pub mod placed_copy;
pub mod placed_link;
pub mod planted_program;
pub mod printed;
pub mod secret_pipe;
pub mod standard_input;
pub mod started_environment;
pub mod streaming;

pub use std::process::ExitCode;
pub use folder_asker::FolderAsker;

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::own_search_path::{for_lookups, lies_in_the_working_folder, program_path, with_program_path};
use crate::search_paths::PATH;

/// What saw hands a program. Its Debug form names the environment's variables and hides their values.
#[derive(Clone, Default)]
pub struct Invocation {
    pub program: PathBuf,
    /// Arguments written before `args`, each in the operating system's own form.
    pub leading_args: Vec<OsString>,
    pub args: Vec<String>,
    /// Paths written after the arguments as the operating system holds them, so a name that is not
    /// UTF-8 reaches the program byte for byte.
    pub paths: Vec<OsString>,
    /// The whole environment the program sees, in the operating system's form.
    pub env: BTreeMap<OsString, OsString>,
    pub cwd: Option<PathBuf>,
    pub stdin: Option<Vec<u8>>,
    pub timeout: Duration,
}

impl Invocation {
    /// Return every argument in the order the program receives them: the leading arguments, the
    /// arguments, then the paths.
    pub fn arguments(&self) -> impl Iterator<Item = &OsStr> {
        let leading = self.leading_args.iter().map(OsString::as_os_str);
        let middle = self.args.iter().map(OsStr::new);
        leading.chain(middle).chain(self.paths.iter().map(OsString::as_os_str))
    }
}

/// What a program did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finished {
    /// The exit code, or `None` when a signal ended it.
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Finished {
    /// Return whether the program exited with 0.
    pub fn succeeded(&self) -> bool {
        self.code == Some(0)
    }
}

/// Why a program did not give an answer.
#[derive(Debug)]
pub enum RunError {
    /// The program could not be started.
    NotStarted(io::Error),
    /// The program did not finish within its time limit and was stopped.
    TimedOut(Duration),
    /// Talking to the program failed.
    Io(io::Error),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunError::NotStarted(error) => write!(f, "could not start: {error}"),
            RunError::TimedOut(limit) => write!(f, "did not answer within {}s", limit.as_secs()),
            RunError::Io(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for RunError {}

const POLL: Duration = Duration::from_millis(5);

fn program_to_start(invocation: &Invocation) -> Result<PathBuf, RunError> {
    let program = on_path::resolved(&invocation.program, &for_lookups(&crate::env::Environment::from_process())).map_err(RunError::NotStarted)?;
    if lies_in_the_working_folder(&program) {
        let refused = format!("{} is in the folder saw runs in", program.display());
        return Err(RunError::NotStarted(io::Error::new(io::ErrorKind::PermissionDenied, refused)));
    }
    Ok(program)
}

/// Run one program on saw's terminal. Takes the invocation. Returns the exit code, none when a
/// signal ended it, or why it did not finish.
pub fn run_on_terminal(invocation: &Invocation) -> Result<Option<i32>, RunError> {
    let mut command = Command::new(program_to_start(invocation)?);
    command.args(invocation.arguments()).env_clear().envs(with_program_path(&invocation.env, &[]));
    if let Some(cwd) = &invocation.cwd {
        command.current_dir(cwd);
    }
    command.stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit());
    let starting = one_at_a_time::starting();
    let mut child = command.spawn().map_err(RunError::NotStarted)?;
    drop(starting);
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().map_err(RunError::Io)? {
            return Ok(status.code());
        }
        if started.elapsed() >= invocation.timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(RunError::TimedOut(invocation.timeout));
        }
        thread::sleep(POLL);
    }
}

/// Runs one invocation to completion, like `run`. A test hands in one that answers as told.
pub type RunInvocation<'a> = dyn Fn(&Invocation) -> Result<Finished, RunError> + 'a;

/// Runs one command and reports its exit code.
pub trait Runner {
    /// Run a command. Takes the command and the environment to run it with, none to keep saw's.
    /// Returns its exit code.
    fn run(&self, argv: &[String], env: Option<&BTreeMap<OsString, OsString>>) -> std::io::Result<Option<i32>>;
}

/// Runs commands on this machine, each within a time limit.
pub struct SystemRunner {
    pub timeout: Duration,
}

impl Runner for SystemRunner {
    fn run(&self, argv: &[String], env: Option<&BTreeMap<OsString, OsString>>) -> std::io::Result<Option<i32>> {
        let invocation = Invocation {
            program: PathBuf::from(&argv[0]),
            args: argv[1..].to_vec(),
            env: env.cloned().unwrap_or_else(|| crate::env::process_environment().into_iter().collect()),
            timeout: self.timeout,
            ..Invocation::default()
        };
        run(&invocation).map(|done| done.code).map_err(|error| std::io::Error::other(error.to_string()))
    }
}

/// Runs one command and reports what it did.
pub trait Asker {
    /// Run a command with saw's environment. Takes the command. Returns what it did, or none when
    /// it could not start or did not finish in time.
    fn ask(&self, argv: &[String]) -> Option<Finished>;
}

/// Asks programs on this machine, each within a time limit.
pub struct SystemAsker {
    pub timeout: Duration,
}

impl Asker for SystemAsker {
    fn ask(&self, argv: &[String]) -> Option<Finished> {
        let (program, args) = argv.split_first()?;
        let invocation = Invocation {
            program: PathBuf::from(program),
            args: args.to_vec(),
            env: crate::env::process_environment().into_iter().collect(),
            timeout: self.timeout,
            ..Invocation::default()
        };
        run(&invocation).ok()
    }
}

/// Return this process's id.
pub fn process_id() -> u32 {
    std::process::id()
}

/// Run one program to completion. Takes the invocation. Returns what it did, or why it did not finish.
pub fn run(invocation: &Invocation) -> Result<Finished, RunError> {
    let mut command = Command::new(program_to_start(invocation)?);
    command.env_clear().envs(with_program_path(&invocation.env, &[]));
    completed(command, invocation)
}

/// Run one program to completion with saw's own environment, every variable passed on unchanged.
/// Takes the invocation, whose environment is not read. Returns what it did, or why it did
/// not finish.
pub fn run_in_saws_environment(invocation: &Invocation) -> Result<Finished, RunError> {
    let mut command = Command::new(program_to_start(invocation)?);
    if let Some(path) = std::env::var_os(PATH) {
        match program_path(&path, &[]) {
            Some(path) => command.env(PATH, path),
            None => command.env_remove(PATH),
        };
    }
    completed(command, invocation)
}

fn completed(command: Command, invocation: &Invocation) -> Result<Finished, RunError> {
    awaited(&mut started(command, invocation)?, invocation)
}

struct Running {
    child: std::process::Child,
    feeder: Option<thread::JoinHandle<()>>,
    stdout: Drained,
    stderr: Drained,
    started: Instant,
}

fn started(mut command: Command, invocation: &Invocation) -> Result<Running, RunError> {
    command.args(invocation.arguments());
    if let Some(cwd) = &invocation.cwd {
        command.current_dir(cwd);
    }
    command
        .stdin(if invocation.stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let starting = one_at_a_time::starting();
    let mut child = command.spawn().map_err(RunError::NotStarted)?;
    drop(starting);
    let feeder = invocation.stdin.clone().zip(child.stdin.take()).map(|(bytes, mut pipe)| {
        thread::spawn(move || {
            let _ = pipe.write_all(&bytes);
        })
    });
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());
    Ok(Running { child, feeder, stdout, stderr, started: Instant::now() })
}

fn awaited(running: &mut Running, invocation: &Invocation) -> Result<Finished, RunError> {
    let status = loop {
        if let Some(status) = running.child.try_wait().map_err(RunError::Io)? {
            break status;
        }
        if running.started.elapsed() >= invocation.timeout {
            let _ = running.child.kill();
            let _ = running.child.wait();
            return Err(RunError::TimedOut(invocation.timeout));
        }
        thread::sleep(POLL);
    };
    drop(running.feeder.take());
    let deadline = running.started + invocation.timeout;
    Ok(Finished {
        code: status.code(),
        stdout: collected(running.stdout.take(), deadline, invocation.timeout)?,
        stderr: collected(running.stderr.take(), deadline, invocation.timeout)?,
    })
}

type Drained = Option<mpsc::Receiver<io::Result<Vec<u8>>>>;

fn drain<R: Read + Send + 'static>(pipe: Option<R>) -> Drained {
    pipe.map(|mut pipe| {
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = sender.send(pipe.read_to_end(&mut bytes).map(|_| bytes));
        });
        receiver
    })
}

fn collected(drained: Drained, deadline: Instant, limit: Duration) -> Result<Vec<u8>, RunError> {
    let Some(receiver) = drained else { return Ok(Vec::new()) };
    let left = deadline.saturating_duration_since(Instant::now());
    match receiver.recv_timeout(left) {
        Ok(read) => read.map_err(RunError::Io),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(RunError::TimedOut(limit)),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(RunError::Io(io::Error::other("a reader stopped"))),
    }
}
