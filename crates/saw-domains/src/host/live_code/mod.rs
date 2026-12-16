//! Tells which running processes are executing code that never touched the disk. Read-only: nothing
//! here signals, stops or ends a process.

pub mod erlang_port;

use std::cell::OnceCell;
use std::collections::HashMap;

use saw_detect::matchers::base::{ContentCheck, build_corroborated_loader_check};
use saw_detect::matchers::content::Corroborators;
use saw_detect::obfuscation::{AnalysisError, analyze_file};
use saw_detect::signatures::{Signature, SignatureError};
use saw_engine::examiner::registry::corroborators;
use saw_engine::policy::packaged_signatures;
use saw_platform::processes::program_gone::program_is_gone;
use saw_platform::processes::{Process, Snapshot, started};
use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText};
use saw_utils::invocation::resolve_invocation;
use saw_utils::patterns::PatternError;
use sha2::{Digest, Sha256};

use super::outcome::CheckStopped;
use erlang_port::{port_programs, runs_for_the_erlang_vm};

const IDENTIFIED: &str = "code this tool has identified";
const FED_ON_STANDARD_INPUT: &str = "a program handed to it on standard input";
const NO_LONGER_ON_DISK: &str = "a program that is no longer on this disk";
const THE_CONTENT_MATCHER: &str = "content";

/// One running process holding code with no file behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveCode {
    pub process: Process,
    pub code: String,
    pub reason: String,
    pub confirmed: bool,
    pub short_name: Option<String>,
}

/// One running process whose code could not be graded, and what stopped the grading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotGraded {
    pub process: Process,
    pub stopped: CheckStopped,
}

/// What one look at the process table found: the processes holding code with no file behind it,
/// and the processes whose code could not be graded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LiveCodeFindings {
    pub found: Vec<LiveCode>,
    pub not_graded: Vec<NotGraded>,
}

/// Name a code argument by a short stable identifier. Takes the code. Returns the identifier, empty
/// for no code.
pub fn fingerprint(code: &str) -> String {
    if code.is_empty() {
        return String::new();
    }
    Sha256::digest(code.as_bytes()).iter().take(6).map(|byte| format!("{byte:02x}")).collect()
}

/// The grade of one code argument: why it is live code, and whether the signatures identify it.
type Grade = Option<(String, bool)>;

/// The grade of one code argument, or what stopped its grading.
type Graded = Result<Grade, CheckStopped>;

/// Finds the running processes executing code with no file behind it, grading each code argument
/// once however often it is asked.
pub struct LiveCodeFinder {
    content_signatures: Vec<Signature>,
    corroborators: Corroborators,
    identifies: OnceCell<Result<ContentCheck, PatternError>>,
    program_is_gone: Box<dyn Fn(u32) -> bool>,
    short_name: Box<dyn Fn(u32) -> Option<String>>,
    grades: HashMap<String, Graded>,
}

impl LiveCodeFinder {
    /// Build a finder.
    pub fn new(
        content_signatures: Vec<Signature>,
        corroborators: Corroborators,
        program_is_gone: Box<dyn Fn(u32) -> bool>,
        short_name: Box<dyn Fn(u32) -> Option<String>>,
    ) -> LiveCodeFinder {
        LiveCodeFinder { content_signatures, corroborators, identifies: OnceCell::new(), program_is_gone, short_name, grades: HashMap::new() }
    }

    /// The finder an audit of this host runs.
    pub fn for_this_host() -> Result<LiveCodeFinder, SignatureError> {
        let signatures = packaged_signatures()?;
        Ok(LiveCodeFinder::new(signatures.for_matcher(THE_CONTENT_MATCHER).to_vec(), corroborators(), Box::new(program_is_gone), Box::new(short_name)))
    }

    /// Swap the check of whether a process runs a program no longer on disk. Takes the check.
    /// Returns the finder.
    pub fn with_program_is_gone(self, program_is_gone: Box<dyn Fn(u32) -> bool>) -> LiveCodeFinder {
        LiveCodeFinder { program_is_gone, ..self }
    }

    /// Swap the reader of the short name the system gives what a process runs. Takes the reader.
    /// Returns the finder.
    pub fn with_short_name(self, short_name: Box<dyn Fn(u32) -> Option<String>>) -> LiveCodeFinder {
        LiveCodeFinder { short_name, ..self }
    }

    /// Every running process executing code with no file behind it, and every one not graded.
    pub fn find(&mut self, snapshot: &Snapshot) -> Result<LiveCodeFindings, CheckStopped> {
        let mut findings = LiveCodeFindings::default();
        let mut found_without_arguments = Vec::new();
        if !snapshot.supported || snapshot.processes.is_empty() {
            return Ok(findings);
        }
        let mut processes_by_pid = HashMap::new();
        for process in &snapshot.processes {
            processes_by_pid.insert(process.pid, process);
        }
        for process in &snapshot.processes {
            if process.identity.as_ref().is_some_and(|identity| identity.zombie) {
                continue;
            }
            let mut graded = None;
            let mut stopped = None;
            let mut reads_stdin = false;
            if !process.argv_unreadable && !process.argv.is_empty() {
                let argv: Vec<SurrogateText> = process.argv.iter().map(SurrogateText::from).collect();
                let invocation = resolve_invocation(&argv);
                reads_stdin = invocation.reads_stdin;
                for code in &invocation.code_args {
                    let code = code.with_surrogates_replaced();
                    match self.graded(&code)? {
                        Ok(Some((reason, confirmed))) => {
                            graded = Some((code, reason, confirmed));
                            break;
                        }
                        Ok(None) => {}
                        Err(why) => {
                            stopped.get_or_insert(why);
                        }
                    }
                }
            }
            if graded.is_none() {
                if reads_stdin && !runs_for_the_erlang_vm(process, &processes_by_pid, port_programs().map_err(value_error)?) {
                    graded = Some((String::new(), FED_ON_STANDARD_INPUT.to_string(), false));
                } else if (self.program_is_gone)(process.pid) {
                    graded = Some((String::new(), NO_LONGER_ON_DISK.to_string(), false));
                }
            }
            if let Some((code, reason, confirmed)) = graded {
                let short_name = if process.argv.is_empty() { (self.short_name)(process.pid) } else { None };
                let live = LiveCode { process: process.clone(), code, reason, confirmed, short_name };
                if process.argv_unreadable || process.argv.is_empty() {
                    found_without_arguments.push(live);
                } else {
                    findings.found.push(live);
                }
            }
            if let Some(stopped) = stopped {
                findings.not_graded.push(NotGraded { process: process.clone(), stopped });
            }
        }
        findings.found.extend(found_without_arguments);
        Ok(findings)
    }

    /// Tell whether the signatures identify code a process was handed, grading each argument once.
    pub fn confirms(&mut self, process: &Process) -> bool {
        if process.argv_unreadable || process.argv.is_empty() || process.identity.as_ref().is_some_and(|identity| identity.zombie) {
            return false;
        }
        let argv: Vec<SurrogateText> = process.argv.iter().map(SurrogateText::from).collect();
        let codes: Vec<String> = resolve_invocation(&argv).code_args.iter().map(|code| code.with_surrogates_replaced()).collect();
        codes.iter().any(|code| matches!(self.graded(code), Ok(Ok(Some((_, true))))))
    }

    /// Grade one code argument, once.
    fn graded(&mut self, code: &str) -> Result<Graded, CheckStopped> {
        if let Some(graded) = self.grades.get(code) {
            return Ok(graded.clone());
        }
        let identifies = self
            .identifies
            .get_or_init(|| build_corroborated_loader_check(&self.content_signatures))
            .as_ref()
            .map_err(|error| pattern_stopped(error.clone()))?;
        let graded = match identifies.check(SurrogateStr::Text(code), &self.corroborators) {
            Err(error) => Err(pattern_stopped(error)),
            Ok(Some(_)) => Ok(Some((IDENTIFIED.to_string(), true))),
            Ok(None) => analyze_file(code, "", true).map(|verdict| verdict.map(|reason| (reason, false))).map_err(analysis_stopped),
        };
        self.grades.insert(code.to_string(), graded.clone());
        Ok(graded)
    }
}

/// Read the short name the system gives what a process runs. Takes the process id. Returns the
/// name, or None for no name.
fn short_name(pid: u32) -> Option<String> {
    started(pid).map(|start| start.name).filter(|name| !name.is_empty())
}

fn pattern_stopped(error: PatternError) -> CheckStopped {
    CheckStopped { kind: "PatternError".to_string(), message: error.to_string() }
}

fn value_error(message: String) -> CheckStopped {
    CheckStopped { kind: "ValueError".to_string(), message }
}

fn analysis_stopped(error: AnalysisError) -> CheckStopped {
    match error {
        AnalysisError::Pattern(error) => pattern_stopped(error),
        AnalysisError::PastTheLastCodePoint(_) => value_error("chr() arg not in range(0x110000)".to_string()),
    }
}
