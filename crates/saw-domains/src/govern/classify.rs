//! Says how saw reads a git or gh command line and what its git stand-in does with it, as
//! `saw govern classify` answers.

use std::path::Path;

use saw_platform::env::{environment_key, Environment as ProcessEnvironment};
use saw_platform::sandbox::Sandbox;

use saw_git::command_typing::command_line::{configured_alias, read_command};
use saw_git::command_typing::git_reads::Git;
use saw_git::command_typing::runs_directly::{decide, folder_acted_on, read_git_line, Decision};
use saw_git::command_typing::typed_command::take_environment;
use saw_git::command_typing::Environment;
use saw_git::folder_guard::{guard, RunWith};

use super::prepare::{checking_git, read_before_replay, Before, CHECK_DID_NOT_FINISH};

/// Holds how saw reads one command line: whether it reads, its subcommand, its folder, whether it
/// brings files and is checked, and the reason or the settings to run a git command with.
#[derive(Debug, Clone, PartialEq)]
pub struct Classified {
    pub readable: bool,
    pub subcommand: Option<String>,
    pub folder: Option<String>,
    pub brings_files: bool,
    pub checked: bool,
    pub reason: Option<String>,
    pub run_with: Option<RunWith>,
}

/// Read a git or gh command line run in a folder with an environment, and say what saw's stand-in
/// does with it.
pub fn classify(repo: &str, tool: &str, args: &[String], environment: &Environment) -> Classified {
    let environ: Environment = environment.iter().map(|(name, value)| (key(name), value.clone())).collect();
    let (left, _taken) = take_environment(&environ);
    let git = Git::new(&left);
    let folder = Path::new(repo);
    let reading = read_command(tool, args, folder, &|at, name| configured_alias(&git, at, name));
    let decided = decide(tool, args, folder, &environ, &git);
    let mut answer = Classified {
        readable: reading.readable,
        subcommand: reading.subcommand.clone(),
        folder: reading.folder.as_ref().map(|place| place.display().to_string()),
        brings_files: decided == Decision::Checked,
        checked: decided != Decision::RunsAsTyped,
        reason: None,
        run_with: None,
    };
    if !reading.readable {
        answer.reason = Some(reading.reason);
        return answer;
    }
    if tool == "git" && answer.checked {
        answer_as_prepare_does(&mut answer, &folder_acted_on(folder, &read_git_line(args)), args, &environ, decided == Decision::CheckedForWhatItNames);
    }
    if tool == "git" && !answer.checked {
        match guard(folder, args, &environ, &left) {
            Ok(run_with) => answer.run_with = Some(run_with),
            Err(refusal) => {
                answer.checked = true;
                answer.reason = Some(refusal);
            }
        }
    }
    answer
}

/// Answer a git command the stand-in sends to saw as `saw govern prepare` answers it before any
/// replay: one it lets through runs as typed, one it asks about or cannot check gives the reason.
fn answer_as_prepare_does(answer: &mut Classified, folder: &Path, args: &[String], environ: &Environment, brings_no_files: bool) {
    let sandbox = Sandbox::new(ProcessEnvironment::from_variables(environ.iter().map(|(name, value)| (name.clone(), value.clone())).collect()));
    let answered = checking_git(&sandbox).map_err(|_| CHECK_DID_NOT_FINISH).and_then(|git| read_before_replay(&git, folder, args, environ, brings_no_files));
    match answered {
        Ok((_, Some(Before::Passthrough(_)))) => {
            answer.brings_files = false;
            answer.checked = false;
        }
        Ok((_, Some(Before::Asks(reason) | Before::Unchecked(reason, _)))) => answer.reason = Some(reason),
        Ok((_, None | Some(Before::ContinuesARebase))) => {}
        Err(why) => answer.reason = Some(why.into()),
    }
}

/// Spell a variable's name the way this system compares names.
fn key(name: &str) -> String {
    environment_key(name.as_ref()).to_string_lossy().into_owned()
}
